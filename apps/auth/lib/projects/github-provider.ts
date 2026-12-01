import type { AuthorizationServer } from "oauth4webapi";
import * as z from "zod";

export const githubMetadata: AuthorizationServer = {
	issuer: "https://github.com",
	authorization_endpoint: "https://github.com/login/oauth/authorize",
	token_endpoint: "https://github.com/login/oauth/access_token",
};

const githubUser = z.object({
	id: z.union([
		z.number().int().positive(),
		z.string().regex(/^[A-Za-z0-9_-]{1,255}$/),
	]),
	email: z.email().max(320).nullish(),
	login: z.string().min(1).max(256),
	name: z.string().max(256).nullish(),
	avatar_url: z.string().max(2048).nullish(),
});
const githubEmails = z.array(
	z.object({
		email: z.email().max(320),
		primary: z.boolean(),
		verified: z.boolean(),
	}),
);

/** Resolve the GitHub account and the verification status of its chosen address. */
export async function githubProfile(
	accessToken: string,
	network: (input: RequestInfo | URL, init?: RequestInit) => Promise<Response>,
) {
	const init: RequestInit = {
		headers: {
			accept: "application/json",
			authorization: "Bearer " + accessToken,
			"user-agent": "AllAuth",
		},
		redirect: "error",
		signal: AbortSignal.timeout(7000),
	};
	const [user, emails] = await Promise.all([
		network("https://api.github.com/user", init),
		network("https://api.github.com/user/emails", init),
	]);
	if (!user.ok) throw new Error("GitHub user profile is unavailable.");
	const profile = githubUser.parse(await user.json());
	const addresses = emails.ok ? githubEmails.parse(await emails.json()) : [];
	const email = (
		profile.email ||
		(addresses.find((row) => row.primary) ?? addresses[0])?.email
	)?.toLowerCase();
	return {
		sub: String(profile.id),
		email,
		email_verified: addresses.some(
			(row) => row.verified && row.email.toLowerCase() === email,
		),
		name: profile.name || profile.login,
		login: profile.login,
		picture: profile.avatar_url ?? undefined,
	};
}
