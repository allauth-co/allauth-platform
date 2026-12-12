import type { AllAuthClient } from "@allauth/js";
import { createAllAuthClient } from "@allauth/js";
import { createAllAuthProxy, createAllAuthServer } from "@allauth/server";

const browser: AllAuthClient = createAllAuthClient();
const unsubscribe: () => void = browser.subscribeSession(({ data }) => {
	const id: string | undefined = data?.user.id;
	void id;
});
unsubscribe();
const options = {
	appOrigin: "https://app.example.test",
	project: "sample-development",
	proxySecret: "x".repeat(64),
};
const proxy: (request: Request) => Promise<Response> =
	createAllAuthProxy(options);
const identity = await createAllAuthServer(options).requireSession(
	new Request(options.appOrigin),
);
const sessionId: string = identity.session.id;
void [sessionId, proxy];
