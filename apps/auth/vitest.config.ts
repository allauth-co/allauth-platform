import { fileURLToPath } from "node:url";
import { defineConfig } from "vitest/config";

export default defineConfig({
	resolve: { alias: { "@": fileURLToPath(new URL(".", import.meta.url)) } },
	test: {
		include: [
			"components/**/*.test.{ts,tsx}",
			"lib/**/*.test.{ts,tsx}",
			"sdk/**/*.test.{ts,tsx}",
			"sdk-js/**/*.test.{ts,tsx}",
			"sdk-server/**/*.test.{ts,tsx}",
			"workers/**/*.test.{ts,tsx}",
		],
		environment: "node",
	},
});
