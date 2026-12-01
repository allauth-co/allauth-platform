import { httpError } from "../http-error";
import { validAvatarProfileImage } from "./protocol";
/** Resolve browser URL aliases before the SQL owner guard; ordinary external images keep their contract. */
export function guardOwnedAvatarProfileImage(
	image: unknown,
	operation: "create" | "update",
	baseURL: string,
) {
	if (!validAvatarProfileImage(image, operation, baseURL))
		throw httpError("BAD_REQUEST", {
			message:
				"Choose the original profile photo uploaded for your current account.",
		});
}
