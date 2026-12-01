import type { PoolClient } from "pg";
import { mutationEventType } from "../control/event-contract";
import { recordOwnedProjectEvent } from "./owned-project-engine-store";

/** Persist the issuer decision and enqueue matching webhooks in its caller's transaction. */
export function recordIssuerMutation(
	client: PoolClient,
	path: string,
	input: {
		userId?: string;
		clientId?: string;
		targetId?: string;
		errorCode?: string;
		userAgent?: string;
		ipAddress?: string;
	},
) {
	const eventPath =
		path === "/oauth2/client/rotate-secret"
			? "/oauth2/rotate-client-secret"
			: path;
	const type = mutationEventType(eventPath);
	if (!type) throw new Error("Unknown issuer audit operation.");
	const { errorCode, ...attributes } = input;
	return recordOwnedProjectEvent(client, {
		type,
		outcome: errorCode ? "failure" : "success",
		actorId: input.userId,
		...attributes,
		metadata: { path, ...(errorCode ? { errorCode } : {}) },
	});
}
