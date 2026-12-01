import { expect, it } from "vitest";
import {
	credentialRoute,
	platformCredentialRealm,
} from "./projects/credential-realm";

it("binds the platform's account routes exclusively to its fixed namespace", () => {
	expect(credentialRoute(platformCredentialRealm, "/api/auth")).toBe("public");
	expect(() =>
		credentialRoute(platformCredentialRealm, "/api/projects/example/auth"),
	).toThrow();
	expect(() =>
		credentialRoute({ slug: "example", schemaName: "public" }, "/api/auth"),
	).toThrow();
	expect(() =>
		credentialRoute({ slug: "platform", schemaName: "public" }, "/api/auth"),
	).toThrow();
});
