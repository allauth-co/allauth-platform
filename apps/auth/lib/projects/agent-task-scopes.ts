/** These are single-use projections, with no customer-defined calls or side effects. */
export const taskCatalog = [
	{
		name: "allauth.profile.read",
		description: "Read your user ID and display name.",
	},
	{
		name: "allauth.organizations.read",
		description:
			"Read the names, IDs, slugs and your roles for up to 100 organizations you belong to.",
	},
	{
		name: "allauth.sessions.summary",
		description: "Count your active signed-in sessions.",
	},
] as const;
export type TaskScope = (typeof taskCatalog)[number]["name"];

/** Scope descriptions are controlled by the service, never supplied by the agent. */
export function isTaskScope(value: unknown): value is TaskScope {
	return taskCatalog.some(({ name }) => name === value);
}
