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
export function phoneOperations(cookie: string) {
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
			"Request SMS for sign-in or enrolment on a recent verified session",
			{
				phone: {
					type: "string",
					pattern: "^\\+[1-9][0-9]{7,14}$",
					writeOnly: true,
				},
				purpose: { type: "string", enum: ["enroll", "sign-in"] },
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
		"/sign-in/phone-number": operation(
			"phoneLogin",
			"Sign in with a previously verified phone and continue MFA",
			proof,
		),
	};
}
