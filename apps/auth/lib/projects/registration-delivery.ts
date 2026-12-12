import type { Pool, PoolClient } from "pg";
import type { AuthPolicy } from "../auth-policy/policy";
import {
	registrationAddressAllowed,
	registrationEmail,
} from "../auth-policy/registration";
import type { AuthEnvironment } from "../configuration";
import { projectEmailEnvironment, setting } from "../configuration";
import { securitySubject } from "../control/security-policy";
import { authenticationEmail } from "../email/authentication";
import { emailConfigured, sendAuthEmail } from "../email/send";
import { httpError } from "../http-error";
import type { DeliveryInput } from "../managed/delivery";
import {
	parseProjectEmailAliases,
	projectEmailAliasVariable,
} from "../project-email-alias-config";
import { isNodeRuntime } from "../runtime";
import { createOwnedProjectSecurity } from "./owned-project-security";
import { projectSecret } from "./project-secret";
import type { Project } from "./registry";
import { consumeProxySessionCheck } from "./session-introspection-admission";
import { checkedProjectSchema, projectOrigin } from "./validation";

type RegistrationProject = Pick<Project, "id" | "schemaName">;
type RegistrationRow = {
	status: "waiting" | "approved" | "invited";
	email: string;
	version: number;
	expiresAt: Date;
	busy: boolean;
};
const conflict = () =>
	httpError("CONFLICT", {
		message: "Registration changed or expired. Refresh before sending email.",
	});
const unavailable = () =>
	httpError("SERVICE_UNAVAILABLE", {
		message:
			"Check the project's email provider and sender settings before sending.",
	});

function transport(env: AuthEnvironment, slug: string) {
	try {
		const email = projectEmailEnvironment(env, slug);
		if (
			!emailConfigured(email) ||
			!email.EMAIL_FROM ||
			!/^[^@\s<>]+@[^\s<>@]+\.[^\s<>@]+$/.test(email.EMAIL_FROM) ||
			setting(env, "ALLAUTH_AUTH_SECRET").trim().length < 32
		)
			throw unavailable();
		const aliases = parseProjectEmailAliases(
			setting(env, projectEmailAliasVariable(slug)),
		);
		return { email, aliases };
	} catch {
		throw unavailable();
	}
}

/** Reserve one explicit manager action, under the same project lock as the grant. */
export async function prepareRegistrationDelivery(
	client: PoolClient,
	project: RegistrationProject,
	policy: AuthPolicy,
	id: string,
	actor: string,
	context: { env: AuthEnvironment; request: Request },
) {
	const { env, request } = context;
	const schema = checkedProjectSchema(project.schemaName);
	const info = (
		await client.query<{ slug: string; primaryOrigin: string }>(
			'SELECT slug,"primaryOrigin" FROM public."allauthProject" WHERE id=$1 AND "schemaName"=$2 FOR SHARE',
			[project.id, schema],
		)
	).rows[0];
	if (!info) throw conflict();
	const origin = projectOrigin.safeParse(info.primaryOrigin);
	if (!origin.success || !origin.data.startsWith("https://"))
		throw httpError("CONFLICT", {
			message: "Set an HTTPS primary origin before sending registration email.",
		});
	const { email: environment, aliases } = transport(env, info.slug);
	const registration = policy.registration;
	const table = '"' + schema + '"."allauthRegistration"';
	const row = (
		await client.query<RegistrationRow>(
			`SELECT status,email,version,"expiresAt",
		("mailRegistrationId"=id AND "mailVersion"=version AND "mailStatus" IN ('reserved','sending') AND "mailAttemptedAt">clock_timestamp()-interval '10 minutes') AS busy
		FROM ${table} WHERE id=$1 AND status IN ('invited','approved','waiting') AND "expiresAt">clock_timestamp() FOR UPDATE`,
			[id],
		)
	).rows[0];
	if (
		!row ||
		row.busy ||
		!registration ||
		!policy.requireEmailVerification ||
		!policy.signUpEnabled ||
		registration.mode === "open" ||
		(row.status !== "invited" && registration.mode !== "waitlist")
	)
		throw conflict();
	const recipient = registrationEmail.parse(row.email);
	if (
		!registrationAddressAllowed(registration, recipient) ||
		Object.hasOwn(aliases, recipient)
	)
		throw httpError("BAD_REQUEST", {
			message:
				"This address is unavailable under the current registration rules.",
		});
	// Primary accounts, legacy case variants and verified secondary mailboxes share this index.
	if (
		(
			await client.query(
				`SELECT 1 FROM "${schema}"."allauthProfileEmail" WHERE mailbox=sha256(convert_to($1::text,'UTF8'))`,
				[recipient],
			)
		).rowCount
	)
		throw conflict();
	const secret = projectSecret(env, project.id);
	const security = createOwnedProjectSecurity({
		secret,
		requireTrustedIP: true,
		trustedIP: (req) =>
			req.headers.get(isNodeRuntime(env) ? "x-real-ip" : "cf-connecting-ip"),
	});
	await client.query(`SET LOCAL search_path TO "${schema}",pg_temp`);
	if (
		await security.admit(client, request, { email: recipient, message: true })
	)
		throw httpError("FORBIDDEN", {
			message: "Project security controls prevent this email request.",
		});
	for (const [kind, value, rule] of [
		["actor", actor, { max: 20, window: 60 }],
		["recipient", recipient, { max: 3, window: 3600 }],
		[row.status, recipient, { max: 1, window: 60 }],
	] as const) {
		const key = await securitySubject(
			secret,
			"registration-mail-" + kind,
			value,
		);
		if (!(await consumeProxySessionCheck(client, key, rule)).allowed)
			throw httpError("TOO_MANY_REQUESTS", {
				message: "Registration email limit reached. Wait before trying again.",
			});
	}
	// A committed version is single use even if delivery times out or the caller loses its response.
	const claim = await client.query(
		`UPDATE ${table} SET version=version+1,"mailRegistrationId"=id,
		"mailVersion"=version+1,"mailAttemptedAt"=clock_timestamp(),"mailStatus"='reserved'
		WHERE id=$1 AND version=$2 AND "expiresAt">clock_timestamp() RETURNING version`,
		[id, row.version],
	);
	if (!claim.rowCount) throw conflict();
	const version = row.version + 1;
	const pending = row.status === "waiting";
	const title = pending
		? "Waitlist request received"
		: row.status === "approved"
			? "Your waitlist request was approved"
			: "You are invited to sign up";
	const host = new URL(origin.data).host;
	const description = pending
		? `We received a request to join the waitlist for ${host}. Access is still pending review.`
		: `You can sign up at ${host} with this email address until ${row.expiresAt.toUTCString()}. You will need to verify your email and meet the current registration rules.`;
	const url = pending ? undefined : new URL("/sign-up", origin.data).href;
	// No provider calls until the transaction has committed. Keep secrets inside this closure.
	return async (database: Pick<Pool, "query">) => {
		const scope = [
			id,
			version,
			project.id,
			origin.data,
			JSON.stringify(policy),
			schema,
			info.slug,
		];
		const active = await database.query<{ started: boolean }>(
			`UPDATE ${table} AS r SET "mailStatus"=CASE WHEN
			EXISTS (SELECT 1 FROM public."allauthProject" p
				JOIN public."allauthAuthConfiguration" c ON c.id=p.id AND c.policy=$5::jsonb
				WHERE p.id=$3 AND p."primaryOrigin"=$4 AND p."schemaName"=$6 AND p.slug=$7)
			AND r."expiresAt">clock_timestamp() AND r."mailAttemptedAt">clock_timestamp()-interval '1 minute'
			AND NOT EXISTS(SELECT 1 FROM "${schema}"."allauthProfileEmail" m WHERE m.mailbox=sha256(convert_to(r.email,'UTF8')))
			THEN 'sending' ELSE 'cancelled' END
			WHERE r.id=$1 AND r.version=$2 AND r."mailStatus"='reserved'
			RETURNING "mailStatus"='sending' AS started`,
			scope,
		);
		if (!active.rows[0]?.started) return "cancelled";
		const delivery: { status: DeliveryInput["status"] } = { status: "failed" };
		try {
			await sendAuthEmail(
				{
					...environment,
					onDelivery: async (result) => {
						delivery.status = result.status;
						await environment.onDelivery?.(result);
					},
				},
				{
					to: recipient,
					subject: title,
					react: authenticationEmail({
						title,
						description,
						url,
						actionLabel: "Create account",
					}),
				},
			);
		} catch {
			delivery.status = "failed";
		}
		const saved = await database.query(
			`UPDATE ${table} SET "mailStatus"=$3 WHERE id=$1 AND version=$2 AND "mailVersion"=$2 AND "mailStatus"='sending'`,
			[id, version, delivery.status],
		);
		if (!saved.rowCount) throw conflict();
		return delivery.status;
	};
}
