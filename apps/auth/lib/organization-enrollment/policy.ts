import * as z from "zod";

const id = z
	.string()
	.min(1)
	.max(512)
	.refine((value) => !value.includes("\0"));
const key = z.string().regex(/^[a-z][a-z0-9-]{0,47}$/);
const count = (value: object) =>
	Object.keys(value).length > 0 && Object.keys(value).length <= 32;
const permissions = z
	.record(
		z.string().regex(/^app\.[a-z][a-z0-9-]{0,47}$/),
		z.array(key).min(1).max(32),
	)
	.refine(count);
const roles = z
	.record(
		key.refine((name) => !["admin", "member", "owner"].includes(name)),
		permissions,
	)
	.refine(count);
const metadata = z.record(z.string(), z.unknown()).refine((value) => {
	const encoded = JSON.stringify(value);
	return (
		!encoded.includes("\\u0000") &&
		new TextEncoder().encode(encoded).length <= 4096
	);
});
const organizationId = id;
export const administration = z.discriminatedUnion("action", [
	z.strictObject({
		action: z.literal("checkDomain"),
		organizationId,
		id: z.uuid(),
	}),
	z.strictObject({
		action: z.literal("removeDomain"),
		organizationId,
		id: z.uuid(),
	}),
	z.strictObject({
		action: z.literal("read"),
		organizationId,
		memberIds: z.array(id).max(25).optional(),
	}),
	z.strictObject({
		action: z.literal("domain"),
		organizationId,
		domain: z.string().trim().toLowerCase().min(3).max(253),
		mode: z.enum(["off", "invitation", "suggestion"]),
	}),
	z.strictObject({
		action: z.literal("metadata"),
		organizationId,
		publicMetadata: metadata,
		privateMetadata: metadata,
	}),
	z.strictObject({ action: z.literal("define"), name: key, roles }),
	z.strictObject({
		action: z.literal("assign"),
		organizationId,
		roleSet: key.nullable(),
	}),
	z.strictObject({
		action: z.literal("grant"),
		organizationId,
		memberId: id,
		roleSet: key,
		role: key.nullable(),
	}),
]);

export const enrollment = z.discriminatedUnion("action", [
	z.strictObject({ action: z.literal("requestDomain"), organizationId }),
	z.strictObject({ action: z.literal("discover") }),
	z.strictObject({ action: z.literal("profile"), organizationId }),
	z.strictObject({ action: z.literal("accept"), organizationId }),
	z.strictObject({ action: z.literal("decline"), organizationId }),
	z.strictObject({ action: z.literal("request"), organizationId }),
	z.strictObject({ action: z.literal("withdraw"), organizationId }),
	z.strictObject({
		action: z.literal("queue"),
		organizationId,
		offset: z.number().int().min(0).max(1_000_000).default(0),
	}),
	z.strictObject({
		action: z.literal("review"),
		organizationId,
		requestId: z.uuid(),
		decision: z.enum(["approve", "reject"]),
	}),
]);

export type Administration = z.infer<typeof administration>;
export type RoleSet = { name: string; roles: z.infer<typeof roles> };
export type DomainChoice = {
	domain: string;
	mode: "off" | "invitation" | "suggestion";
};
export type DomainProof = {
	domain: string;
	hostname: string;
	challenge: string;
	verified: boolean;
	id: string;
	expiresAt: string;
};
export type OrganizationSettings = {
	proofs?: DomainProof[];
	domains: DomainChoice[];
	grants: { memberId: string; role: string }[];
	roleSets: RoleSet[];
	profile: {
		roleSet: string | null;
		publicMetadata: Record<string, unknown>;
		privateMetadata: Record<string, unknown>;
	};
};
export type InvitationOffer = {
	organizationId: string;
	name: string;
	mode: "invitation" | "suggestion";
	pending: boolean;
};
export type EnrollmentQueue = {
	requests: { id: string; email: string; createdAt: string }[];
	more: boolean;
};

/** Exact verified email match only. Do not apply SSO subdomain discovery rules here. */
export function emailDomain(email: string) {
	return z.email().safeParse(email).success
		? email.split("@")[1]?.toLowerCase()
		: undefined;
}
