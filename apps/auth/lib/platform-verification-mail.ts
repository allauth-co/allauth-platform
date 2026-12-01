import type { Pool } from "pg";
import { authenticationEmail } from "./email/authentication";
import type { EmailEnvironment } from "./email/send";
import { sendAuthEmail } from "./email/send";
import { createOwnedEmailVerification } from "./projects/owned-email-verification";

/** Both platform registration and unverified-password sign-in send the same signed proof. */
export function platformVerificationMail(
	database: Pool,
	issuer: string,
	signingSecret: string,
	email: EmailEnvironment,
) {
	const proof = createOwnedEmailVerification({
		database,
		schemaName: "public",
		signingSecret,
	});
	return async (
		user: { id: string; name: string; email: string },
		callbackURL: string,
	) => {
		const url = new URL("/api/auth/verify-email", issuer);
		url.searchParams.set("token", await proof.issue(user));
		url.searchParams.set("callbackURL", callbackURL);
		await sendAuthEmail(email, {
			to: user.email,
			fromName: "AllAuth",
			subject: "Verify your AllAuth email",
			react: authenticationEmail({
				title: "Verify your email",
				description: `Hello ${user.name}, confirm your email address for AllAuth.`,
				url: url.href,
				actionLabel: "Verify email",
			}),
		});
	};
}
