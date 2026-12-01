import type { GenericEndpointContext } from "@better-auth/core";
import { APIError } from "better-auth";
import { createAuthEndpoint } from "better-auth/api";
import { rolesInclude } from "../configuration";
import type { ControlLogFilters } from "./log-queries";
import {
	controlLogDetailQuery,
	controlLogsQuery,
	queryControlLogs,
} from "./log-queries";
import type { ControlDatabase, ControlPrincipal } from "./types";

export * from "./log-queries";

interface LogOptions {
	database?: ControlDatabase;
	requireAdmin: (ctx: GenericEndpointContext) => Promise<ControlPrincipal>;
	requireSession: (ctx: GenericEndpointContext) => Promise<ControlPrincipal>;
	retentionDays: () => Promise<number>;
}
/** Native log explorer preserves account/organization/realm boundaries for list and detail equally. */
export function createControlLogs(options: LogOptions) {
	async function authorize(
		ctx: GenericEndpointContext,
		filters: ControlLogFilters,
	) {
		ctx.setHeader("cache-control", "no-store");
		ctx.setHeader("pragma", "no-cache");
		if (filters.scope === "admin") {
			await options.requireAdmin(ctx);
			return;
		}
		const current = await options.requireSession(ctx);
		if (filters.scope === "organization") {
			if (!filters.organizationId)
				throw new APIError("BAD_REQUEST", {
					message: "Choose an organization.",
				});
			if (current.session.impersonatedBy) throw new APIError("FORBIDDEN");
			const member = await ctx.context.adapter.findOne<{ role: string }>({
				model: "member",
				where: [
					{ field: "organizationId", value: filters.organizationId },
					{ field: "userId", value: current.user.id },
				],
				select: ["role"],
			});
			if (
				!member ||
				(!rolesInclude(member.role, "owner") &&
					!rolesInclude(member.role, "admin"))
			)
				throw new APIError("FORBIDDEN", {
					message: "An organization owner or administrator is required.",
				});
		} else {
			if (filters.userId && filters.userId !== current.user.id)
				throw new APIError("FORBIDDEN");
			if (filters.organizationId) throw new APIError("BAD_REQUEST");
			filters.userId = current.user.id;
		}
	}
	return {
		endpoints: {
			controlLogs: createAuthEndpoint(
				"/control/logs",
				{ method: "GET", requireHeaders: true, query: controlLogsQuery },
				async (ctx) => {
					const filters = { ...ctx.query };
					await authorize(ctx, filters);
					return ctx.json(
						await queryControlLogs(
							ctx.context.adapter,
							options.database,
							filters,
							await options.retentionDays(),
						),
					);
				},
			),
			controlLogDetail: createAuthEndpoint(
				"/control/logs/detail",
				{ method: "GET", requireHeaders: true, query: controlLogDetailQuery },
				async (ctx) => {
					const filters = { ...ctx.query, limit: 1, offset: 0 };
					await authorize(ctx, filters);
					const result = await queryControlLogs(
						ctx.context.adapter,
						options.database,
						filters,
						await options.retentionDays(),
					);
					if (!result.events[0])
						throw new APIError("NOT_FOUND", {
							message:
								"This log entry is unavailable in this scope or outside retention.",
						});
					return ctx.json({ event: result.events[0] });
				},
			),
		},
	};
}
