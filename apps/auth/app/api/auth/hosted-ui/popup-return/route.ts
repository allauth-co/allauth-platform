import { popupCompletion } from "@/sdk/oauth-popup";

/** Static landing page for a hosted sign-in window. */
export function GET() {
	return popupCompletion();
}
