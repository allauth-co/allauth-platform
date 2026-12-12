import { oauthAdministration } from "@/lib/managed/oauth-admin";

export function GET(request: Request) {
	return oauthAdministration(request);
}
export const PATCH = GET;
