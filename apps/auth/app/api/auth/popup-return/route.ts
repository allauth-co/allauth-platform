import { popupCompletion } from "@/sdk/oauth-popup";

/** Static landing page for a platform sign-in window. */
export function GET() {
	return popupCompletion();
}
