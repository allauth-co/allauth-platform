import { after } from "next/server";
import * as z from "zod";
import { json } from "@/lib/api";
import { getAuthEnvironment } from "@/lib/auth";
import { setting } from "@/lib/configuration";
import { consoleBody } from "@/lib/console/database";
import { recordSdkVersionObservation } from "@/lib/notifications/repository";
import { backendCredentialRepository } from "@/lib/projects/backend-credentials";
import { readLegacyProjectKeyring } from "@/lib/projects/legacy-project-keyring";
import { ownedSCIMError } from "@/lib/projects/owned-project-scim-discovery";
import { projectEngineSelected } from "@/lib/projects/project-engine-internal-selection";
import type { ProjectProtocolBody } from "@/lib/projects/project-protocol-body";
import {
	prepareProjectProtocolBody,
	projectProtocolBody,
} from "@/lib/projects/project-protocol-body";
import { getProject, projectRegistryPool } from "@/lib/projects/registry";
import {
	projectSecret,
	withResolvedProjectAuthEngine,
} from "@/lib/projects/runtime";
import {
	handleServiceDirectoryRequest,
	hasServiceDirectoryCredentials,
} from "@/lib/projects/service-directory-transport";
import { prepareProjectAuthentication } from "@/lib/projects/session-introspection";
import { isHttpError } from "../../../../../../lib/http-error";

export const runtime = "nodejs";
export const dynamic = "force-dynamic";

function protocolBodyTimeout(protocol: ProjectProtocolBody) {
	return protocol === "scim"
		? ownedSCIMError(408, "The SCIM request body timed out")
		: json(
				{
					code: "INVALID_SAML_RESPONSE",
					message: "The SAML request body timed out.",
				},
				408,
			);
}

async function handle(
	request: Request,
	context: { params: Promise<{ slug: string }> },
) {
	let timedOut: (() => boolean) | undefined;
	let protocol: ProjectProtocolBody | null = null;
	try {
		const { slug } = await context.params;
		if (
			!new URL(request.url).pathname.startsWith(`/api/projects/${slug}/auth/`)
		)
			return json({ error: "Project authentication route not found." }, 404);
		const environment = await getAuthEnvironment();
		const project = await getProject(slug, environment);
		const pathname = new URL(request.url).pathname;
		if (
			pathname === `/api/projects/${project.slug}/auth/managed-organizations`
		) {
			const headers = { "Cache-Control": "no-store" };
			if (request.method !== "POST")
				return new Response(null, {
					status: 405,
					headers: { ...headers, Allow: "POST" },
				});
			if (
				[
					"origin",
					"cookie",
					"authorization",
					"sec-fetch-site",
					"allauth-proxy-signature",
				].some((name) => request.headers.has(name))
			)
				return Response.json(
					{
						code: "UNAUTHORIZED",
						message: "A server-scoped organization credential is required.",
					},
					{ status: 401, headers },
				);
			const credentialId = await backendCredentialRepository(
				projectRegistryPool(environment),
			).authorizeManaged(project.id, request.headers);
			const body = await consoleBody(request);
			return await withResolvedProjectAuthEngine(
				project,
				async ({ engine, consumeAdmission }) => {
					if (!engine.manageOrganization)
						return Response.json(
							{
								code: "MANAGED_ORGANIZATIONS_UNAVAILABLE",
								message:
									"Managed organizations are unavailable in this environment.",
							},
							{ status: 503, headers },
						);
					const admission = await consumeAdmission(
						`managed-organizations:v1:${project.id}:${credentialId}`,
					);
					if (!admission.allowed)
						return Response.json(
							{ code: "RATE_LIMITED", message: "Try again shortly." },
							{
								status: 429,
								headers: {
									...headers,
									"Retry-After": String(
										Math.max(1, Math.ceil(admission.retryAfter)),
									),
								},
							},
						);
					const result = await engine.manageOrganization(body, credentialId);
					result.headers.set("Cache-Control", "no-store");
					return result;
				},
				environment,
			);
		}
		if (
			!request.headers.get("allauth-proxy-signature") &&
			projectEngineSelected(environment, project)
		)
			protocol = projectProtocolBody(
				request,
				`/api/projects/${project.slug}/auth`,
			);
		const protocolBody = protocol
			? await prepareProjectProtocolBody(request, protocol)
			: null;
		timedOut = protocolBody?.timedOut;
		if (protocol && timedOut?.()) return protocolBodyTimeout(protocol);
		const transport = protocolBody?.request ?? request;
		const prepare = () =>
			prepareProjectAuthentication(transport, project, environment, {
				consumeBody: true,
			});
		const directoryRequest = hasServiceDirectoryCredentials(request, project);
		// The dedicated directory credential path is GET-only and has no body.
		// Other signed requests must finish verification before holding a writer lease.
		const prepared = directoryRequest ? undefined : await prepare();
		const response = await withResolvedProjectAuthEngine(
			project,
			async ({ engine, consumeAdmission }) => {
				if (directoryRequest) {
					const directory = await handleServiceDirectoryRequest(
						request,
						project,
						{
							authorize: async (headers) => {
								await backendCredentialRepository(
									projectRegistryPool(environment),
								).authorize(project.id, headers);
							},
							consume: consumeAdmission,
							read: (operation, headers, query) =>
								engine.readDirectory(operation, headers, query),
						},
					);
					if (directory) return directory;
				}
				const authentication = prepared ?? (await prepare());
				const result = await authentication.dispatch(
					() =>
						readLegacyProjectKeyring(
							projectSecret(environment, project.id),
							setting(environment, "ALLAUTH_AUTH_SECRETS"),
						).signingSecret,
					{
						scope: engine,
						consume: consumeAdmission,
						session: (_headers, verified) => engine.readSession(verified),
						fallback: (verified) => engine.dispatch(verified),
					},
				);
				const version = request.headers.get("x-allauth-sdk-version");
				if (authentication.signed && version) {
					// Authentication has already verified the app proxy. Optional version
					// reporting never changes its result or adds database latency to it.
					after(async () => {
						try {
							await recordSdkVersionObservation(project, version, environment);
						} catch {
							console.warn("AllAuth SDK version observation will retry.");
						}
					});
				}
				return result;
			},
			environment,
		);
		if (protocol && timedOut?.()) return protocolBodyTimeout(protocol);
		response.headers.set("Cache-Control", "no-store");
		response.headers.set("Pragma", "no-cache");
		return response;
	} catch (error) {
		if (protocol && timedOut?.()) return protocolBodyTimeout(protocol);
		if (isHttpError(error))
			return json(
				{ error: error.body?.message || "Request not permitted." },
				error.statusCode,
			);
		if (error instanceof z.ZodError)
			return json({ error: "Invalid project." }, 400);
		console.error(
			"AllAuth project request failed",
			error instanceof Error ? error.name : "UnknownError",
		);
		return json({ error: "Authentication is temporarily unavailable." }, 503);
	}
}
export const GET = handle;
export const POST = handle;

/** Other project endpoints keep their current method surface. */
async function scimMutation(
	request: Request,
	context: { params: Promise<{ slug: string }> },
) {
	const { slug } = await context.params;
	const path = new URL(request.url).pathname;
	const basePath = `/api/projects/${slug}/auth/scim/v2/`;
	if (
		!path.startsWith(basePath) ||
		!/^(?:Users|Groups)\/[^/]+$/.test(path.slice(basePath.length))
	)
		return new Response(null, {
			status: 405,
			headers: { Allow: "GET, POST", "Cache-Control": "no-store" },
		});
	return handle(request, context);
}

export const PUT = scimMutation;
export const PATCH = scimMutation;
export const DELETE = scimMutation;
