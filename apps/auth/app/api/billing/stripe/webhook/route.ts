import { json } from "@/lib/api";
import { getAuthEnvironment } from "@/lib/auth";
import { receiveStripeWebhook } from "@/lib/billing/webhook";
import { isHttpError } from "../../../../../lib/http-error";

export async function POST(request: Request) {
	try {
		return json(
			await receiveStripeWebhook(request, await getAuthEnvironment()),
		);
	} catch (error) {
		if (isHttpError(error))
			return json(
				{ error: error.body?.message ?? "The webhook could not be accepted." },
				error.statusCode,
			);
		return json(
			{ error: "The webhook could not be accepted. Retry this delivery." },
			503,
		);
	}
}
