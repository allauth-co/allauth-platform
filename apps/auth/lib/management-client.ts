import { createAllAuthClient } from "@/sdk/client";
import { authError } from "@/sdk/helpers";
import { projectSlug } from "./projects/validation";

function createManagementClient(project?: string) {
	const path = project ? `/api/projects/${project}/auth` : "/api/auth";
	const prefix = project ? "project-admin" : "admin";
	const sessionClient = createAllAuthClient(path, () => {});
	async function write(operation: string, body: object) {
		const response = await fetch(`${path}/${prefix}/${operation}`, {
			method: "POST",
			headers: {
				accept: "application/json",
				"content-type": "application/json",
			},
			credentials: "same-origin",
			redirect: "error",
			cache: "no-store",
			body: JSON.stringify(body),
		});
		if (!response.ok)
			return {
				error: { message: authError(await response.json().catch(() => null)) },
			};
		return { error: null };
	}
	type Account = { userId: string };
	return {
		getSession: sessionClient.getSession,
		admin: {
			createUser: (input: {
				name: string;
				email: string;
				password: string;
				role: string;
			}) => write("create-user", input),
			setRole: (input: Account & { role: string }) => write("set-role", input),
			revokeUserSessions: (input: Account) =>
				write("revoke-user-sessions", input),
			requirePasswordReset: (input: Account) =>
				write("require-password-reset", input),
			impersonateUser: (input: Account) => write("impersonate-user", input),
			stopImpersonating: () => write("stop-impersonating", {}),
			banUser: (input: Account & { banReason: string }) =>
				write("ban-user", input),
			unbanUser: (input: Account) => write("unban-user", input),
			removeUser: (input: Account) => write("remove-user", input),
		},
	};
}
const clients = new Map<string, ReturnType<typeof createManagementClient>>();
/** Select the existing console namespace for each operation and keep reads bound to its realm. */
export function getManagementClient(project?: string) {
	if (project !== undefined) projectSlug.parse(project);
	const key = project ?? "";
	let client = clients.get(key);
	if (!client) {
		client = createManagementClient(project);
		if (clients.size >= 12) clients.delete(clients.keys().next().value!);
		clients.set(key, client);
	}
	return client;
}
export function projectManagementPath(path: string, project?: string): string {
	if (!project) return path;
	projectSlug.parse(project);
	return `${path}${path.includes("?") ? "&" : "?"}project=${encodeURIComponent(project)}`;
}
