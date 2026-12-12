/** Format integer strings without rounding through a JavaScript floating-point total. */
export function receiptAmount(currency: string, amount: string) {
	const digits = ["ISK", "UGX"].includes(currency)
		? 2
		: currency === "MGA"
			? 0
			: (new Intl.NumberFormat("en-US", {
					style: "currency",
					currency,
				}).resolvedOptions().maximumFractionDigits ?? 2);
	const negative = amount.startsWith("-");
	const parts = (negative ? amount.slice(1) : amount).padStart(digits + 1, "0");
	const integer = digits ? parts.slice(0, -digits) : parts;
	return (
		(negative ? "−" : "") +
		BigInt(integer).toLocaleString("en-US") +
		(digits ? "." + parts.slice(-digits) : "")
	);
}
