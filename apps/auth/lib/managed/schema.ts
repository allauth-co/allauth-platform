const id = { type: "string", format: "uuid" };
const proof = {
	id,
	code: { type: "string", pattern: "^[0-9]{4,10}$", writeOnly: true },
};
const challenge = {
	name: "x-allauth-challenge",
	in: "header",
	required: false,
	description:
		"Required when bot checks are enabled. Use a fresh Turnstile token for the sms action.",
	schema: { type: "string", maxLength: 2048 },
};

/** Browser operations shared between the platform issuer and managed tenant issuers. */
export function phoneOperations(
	cookie: string,
	settings?: { phoneSignUp: boolean; smsSecondFactor: boolean },
) {
	const purposes = [
		"enroll",
		settings?.smsSecondFactor ? "second-factor" : "sign-in",
	];
	if (settings?.phoneSignUp) purposes.push("sign-up");
	function operation(
		operationId: string,
		summary: string,
		properties: Record<string, unknown>,
		signedIn = false,
	) {
		return {
			post: {
				operationId,
				summary,
				security: signedIn ? [{ [cookie]: [] }] : [],
				...(operationId === "sendSms" && { parameters: [challenge] }),
				...(operationId === "registerWithPhone" && {
					parameters: [
						{
							...challenge,
							description:
								"Required when bot checks are enabled. Use a fresh Turnstile token for the register action.",
						},
					],
				}),
				requestBody: {
					required: true,
					content: {
						"application/json": {
							schema: {
								type: "object",
								properties,
								required: Object.keys(properties),
								additionalProperties: false,
							},
						},
					},
				},
				responses: {
					200: {
						description:
							operationId === "sendSms"
								? "Opaque challenge ID. Delivery depends on eligibility."
								: operationId === "phoneLogin"
									? "Session cookie or pending MFA challenge"
									: "Operation result",
					},
					400: { description: "Invalid request or expired proof" },
					403: { description: "Unavailable or verification required" },
					429: { description: "Rate or monthly limit reached" },
				},
			},
		};
	}
	return {
		"/phone-number/status": operation(
			"phoneOptions",
			"Read available methods, challenge policy and own masked phone hint",
			{},
		),
		"/phone-number/send-otp": operation(
			"sendSms",
			"Request an SMS code for a supported purpose",
			{
				phone: {
					type: "string",
					pattern: "^\\+[1-9][0-9]{7,14}$",
					writeOnly: true,
				},
				purpose: { type: "string", enum: purposes },
			},
		),
		"/phone-number/verify": operation(
			"enrolPhone",
			"Confirm phone on the original account session",
			proof,
			true,
		),
		"/phone-number/remove": operation(
			"removePhone",
			"Remove the number on a recent verified session",
			{},
			true,
		),
		...(settings?.phoneSignUp && {
			"/phone-number/confirm-sign-up": operation(
				"confirmSignUpPhone",
				"Verify a registration phone in the original browser",
				proof,
			),
			"/sign-up/phone-number": operation(
				"registerWithPhone",
				"Create a new account with a confirmed phone and an email code in the original browser",
				{
					id,
					name: { type: "string", maxLength: 256 },
					email: { type: "string", format: "email", maxLength: 320 },
					otp: { type: "string", pattern: "^[0-9]{6}$", writeOnly: true },
				},
			),
		}),
		...(settings?.smsSecondFactor && {
			"/session-tasks/verify-sms": operation(
				"verifySmsFactor",
				"Continue a pending sign-in using the original task cookie and SMS code",
				proof,
			),
		}),
		...(!settings?.smsSecondFactor && {
			"/sign-in/phone-number": operation(
				"phoneLogin",
				"Sign in with a previously verified phone and continue MFA",
				proof,
			),
		}),
	};
}
