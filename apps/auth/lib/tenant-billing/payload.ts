import { httpError } from "../http-error";

/** Read signed UTF-8 requests with a hard byte limit before parsing. */
export async function boundedPayload(request: Request, limit: number) {
	const reader = request.body?.getReader();
	if (!reader) throw httpError("BAD_REQUEST");
	const bytes = new Uint8Array(limit);
	let length = 0;
	try {
		for (;;) {
			const { done, value } = await reader.read();
			if (done) break;
			if (length + value.byteLength > bytes.byteLength) {
				await reader.cancel();
				throw httpError("PAYLOAD_TOO_LARGE");
			}
			bytes.set(value, length);
			length += value.byteLength;
		}
		try {
			return new TextDecoder("utf-8", { fatal: true, ignoreBOM: true }).decode(
				bytes.subarray(0, length),
			);
		} catch {
			throw httpError("BAD_REQUEST");
		}
	} finally {
		reader.releaseLock();
	}
}
