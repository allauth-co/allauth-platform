import { createHmac, randomUUID } from "node:crypto";
import { exportJWK, generateKeyPair, importJWK } from "jose";
import * as z from "zod";
import type { AuthEnvironment } from "../configuration";
import { setting } from "../configuration";
import {
	openLegacyUnversionedRecord,
	sealLegacyUnversionedRecord,
} from "../legacy-encrypted-record";
import { projectSecret } from "../projects/project-secret";

const coordinate = z.string().regex(/^[a-zA-Z0-9_-]{43}$/);
const curve = z.object({
	kty: z.literal("EC"),
	crv: z.literal("P-256"),
	x: coordinate,
	y: coordinate,
});
const privateJwk = curve.extend({ d: coordinate });
// Explicit public projection drops unrecognised fields, including any private parameters.
export const publicJwk = curve.extend({
	kid: z.uuid(),
	use: z.literal("sig"),
	alg: z.literal("ES256"),
});

function wrappingSecret(env: AuthEnvironment, id: string, kid: string) {
	if (setting(env, "ALLAUTH_AUTH_SECRET").length < 32)
		throw new Error("A strong signing secret is required.");
	return createHmac("sha256", projectSecret(env, id))
		.update(JSON.stringify(["allauth-template-key-v1", id, kid]))
		.digest("hex");
}

/** Generate a key isolated from project OAuth, cookie and platform signers. */
export async function createTemplateKey(env: AuthEnvironment, id: string) {
	const kid = randomUUID();
	const key = await generateKeyPair("ES256", { extractable: true });
	const publicKey = publicJwk.parse({
		...(await exportJWK(key.publicKey)),
		kid,
		use: "sig",
		alg: "ES256",
	});
	const privateKey = sealLegacyUnversionedRecord(
		JSON.stringify(privateJwk.parse(await exportJWK(key.privateKey))),
		wrappingSecret(env, id, kid),
	);
	return { publicKey, privateKey };
}

/** Open the current project key only after all issuance checks have passed. */
export async function templateSigner(
	env: AuthEnvironment,
	id: string,
	publicKey: unknown,
	privateKey: string,
) {
	const { kid, x, y } = publicJwk.parse(publicKey);
	const jwk = privateJwk.parse(
		JSON.parse(
			openLegacyUnversionedRecord(privateKey, wrappingSecret(env, id, kid)),
		),
	);
	if (jwk.x !== x || jwk.y !== y) throw new Error("Mismatched template key.");
	return { kid, key: await importJWK(jwk, "ES256") };
}
