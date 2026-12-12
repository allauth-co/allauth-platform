import { httpError } from "../http-error";

/** Small management forms have bounded JSON bodies; malformed/oversized inputs never reach a mutation. */
export async function consoleBody(
	request: Request,
	maximumBytes = 16_384,
): Promise<unknown> {
	if (
		!request.headers
			.get("content-type")
			?.split(";")[0]
			?.trim()
			.endsWith("/json")
	)
		throw httpError("BAD_REQUEST", { message: "Send a JSON object." });
	const reader = request.body?.getReader();
	if (!reader) throw httpError("BAD_REQUEST");
	const chunks: Uint8Array[] = [];
	let bytes = 0;
	try {
		for (;;) {
			const next = await reader.read();
			if (next.done) break;
			bytes += next.value.length;
			if (bytes > maximumBytes) {
				await reader.cancel();
				throw httpError("PAYLOAD_TOO_LARGE");
			}
			chunks.push(next.value);
		}
	} finally {
		reader.releaseLock();
	}
	const buffer = new Uint8Array(bytes);
	let offset = 0;
	for (const chunk of chunks) {
		buffer.set(chunk, offset);
		offset += chunk.length;
	}
	try {
		return JSON.parse(
			new TextDecoder("utf-8", { fatal: true }).decode(buffer),
		) as unknown;
	} catch {
		throw httpError("BAD_REQUEST", { message: "Invalid JSON." });
	}
}
