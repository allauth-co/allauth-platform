"use client";

import { useQuery } from "@tanstack/react-query";
import type { FormEvent } from "react";
import { useState } from "react";
import { toast } from "sonner";
import { Button } from "@/components/ui/button";
import type { OrganizationSettings } from "@/lib/organization-enrollment/policy";
import {
	managementRequest,
	Pagination,
	SearchField,
	StateMessage,
} from "./common";
import { useConsoleOrganizationMembers } from "./organization-team";

type Selected = { project: string; organizationId: string };
const field = "rounded-md border border-input bg-background px-3 py-2 text-sm";
const example = { analyst: { "app.reports": ["read"] } };

/** Opening the policy editor fetches workspace-admin-only data for this project. */
export function OrganizationPolicy({ project, organizationId }: Selected) {
	const [open, setOpen] = useState(false);
	return (
		<section className="console-detail-section">
			<h3>Organization policies</h3>
			<p className="mb-3 text-xs text-muted-foreground">
				Manage verified domains, application roles and metadata as a workspace
				administrator.
			</p>
			<Button
				type="button"
				size="sm"
				variant="outline"
				aria-expanded={open}
				onClick={() => setOpen(!open)}
			>
				{open ? "Close policy editor" : "Edit organization policies"}
			</Button>
			{open && (
				<PolicyEditor
					key={project + "/" + organizationId}
					project={project}
					organizationId={organizationId}
				/>
			)}
		</section>
	);
}

function PolicyEditor({ project, organizationId }: Selected) {
	const [busy, setBusy] = useState(false);
	const [edit, setEdit] = useState("");
	const [search, setSearch] = useState("");
	const [offset, setOffset] = useState(0);
	const members = useConsoleOrganizationMembers({
		project,
		organizationId,
		search,
		offset,
	});
	const memberIds = members.data?.members.map((member) => member.id) ?? [];
	const call = <T,>(body: object, signal?: AbortSignal) =>
		managementRequest<T>(
			"/api/admin/projects/" +
				encodeURIComponent(project) +
				"/organization-policy",
			{ method: "POST", body: JSON.stringify(body), signal },
		);
	const query = useQuery<OrganizationSettings>({
		queryKey: ["organization-policy", project, organizationId, memberIds],
		gcTime: 0,
		placeholderData: (previous) => previous,
		retry: false,
		queryFn: ({ signal }) =>
			call<OrganizationSettings>(
				{ action: "read", organizationId, memberIds },
				signal,
			),
	});
	const data = query.data;
	if (!data || query.error)
		return <StateMessage loading={query.isPending} error={query.error} />;
	const current = data.roleSets.find(
		(item) => item.name === data.profile.roleSet,
	);
	const editing = data.roleSets.find((item) => item.name === edit);
	async function save(body: object, confirmation?: string) {
		if (busy || (confirmation && !window.confirm(confirmation))) return;
		setBusy(true);
		try {
			await call(body);
			await query.refetch();
			toast.success("Organization policy saved");
		} catch (error) {
			toast.error(
				error instanceof Error ? error.message : "Could not save this change.",
			);
		} finally {
			setBusy(false);
		}
	}
	function submit(event: FormEvent<HTMLFormElement>, definition: boolean) {
		event.preventDefault();
		const form = new FormData(event.currentTarget);
		const read = (key: string): unknown =>
			JSON.parse(String(form.get(key))) as unknown;
		try {
			if (definition)
				void save(
					{
						action: "define",
						name: String(form.get("name")),
						roles: read("roles"),
					},
					"Save these permissions across every organization using this role set? Removed roles will lose all grants.",
				);
			else
				void save({
					action: "metadata",
					organizationId,
					publicMetadata: read("publicMetadata"),
					privateMetadata: read("privateMetadata"),
				});
		} catch {
			toast.error("Enter a valid JSON object for each field.");
		}
	}
	return (
		<fieldset disabled={busy} className="mt-5 grid min-w-0 gap-5 text-sm">
			<div className="grid gap-3">
				<h4 className="font-medium">Verified email domains</h4>
				<p className="text-xs text-muted-foreground">
					Invitations let verified users join as members. Suggestions require
					approval. Changing modes clears pending requests.
				</p>
				{data.proofs?.map((proof) => (
					<div
						className="grid gap-2 break-all rounded-md border p-3"
						key={proof.id}
					>
						<strong>{proof.domain}</strong>
						<span>
							{proof.verified ? "Verified until" : "Check before"}{" "}
							{new Date(proof.expiresAt).toLocaleString()}
						</span>
						<span>
							TXT name <code>{proof.hostname}</code>
						</span>
						<span>
							TXT value <code>{proof.challenge}</code>
						</span>
						<div className="flex flex-wrap gap-2">
							{!proof.verified && (
								<Button
									type="button"
									size="sm"
									onClick={() =>
										void save({
											action: "checkDomain",
											organizationId,
											id: proof.id,
										})
									}
								>
									Check DNS
								</Button>
							)}
							<Button
								type="button"
								size="sm"
								variant="outline"
								onClick={() =>
									void save(
										{ action: "removeDomain", organizationId, id: proof.id },
										"Remove this proof and clear enrollment requests based on it?",
									)
								}
							>
								Remove proof
							</Button>
						</div>
					</div>
				))}
				{data.domains.length === 0 && (
					<p>
						Verify an SSO domain or ask an organization owner to request DNS
						instructions under People. Directory-managed organizations cannot
						use domain enrollment.
					</p>
				)}
				{data.domains.map(({ domain, mode }) => (
					<label key={domain} className="grid gap-1">
						{domain}
						<select
							value={mode}
							className={field}
							onChange={(event) => {
								const next = event.target.value;
								void save(
									{ action: "domain", organizationId, domain, mode: next },
									next === "invitation"
										? "Allow verified accounts at " +
												domain +
												" to join without administrator approval and clear pending requests?"
										: "Change enrollment for " +
												domain +
												" and clear pending requests?",
								);
							}}
						>
							<option value="off">Off</option>
							<option value="invitation">Offer invitation</option>
							<option value="suggestion">Suggest membership with review</option>
						</select>
					</label>
				))}
			</div>
			<form
				onSubmit={(event) => submit(event, false)}
				className="grid gap-3 border-t pt-4"
			>
				<h4 className="font-medium">Organization metadata</h4>
				<p className="text-xs text-muted-foreground">
					Use a JSON object up to 4 KB in each field. Keep credentials out of
					metadata.
				</p>
				{(["publicMetadata", "privateMetadata"] as const).map((key) => (
					<label key={key} className="grid gap-1">
						{key === "publicMetadata"
							? "Public to verified members"
							: "Private to workspace administrators"}
						<textarea
							name={key}
							required
							className={field + " font-mono"}
							rows={3}
							spellCheck={false}
							defaultValue={JSON.stringify(data.profile[key], null, 2)}
						/>
					</label>
				))}
				<Button size="sm" variant="outline">
					Save metadata
				</Button>
			</form>
			<div className="grid gap-3 border-t pt-4">
				<h4 className="font-medium">Application roles</h4>
				<p className="text-xs text-muted-foreground">
					Changing the set removes current application grants for this
					organization. AllAuth membership roles stay the same.
				</p>
				<label className="grid gap-1">
					Assigned role set
					<select
						className={field}
						value={data.profile.roleSet ?? ""}
						onChange={(event) =>
							void save(
								{
									action: "assign",
									organizationId,
									roleSet: event.target.value || null,
								},
								"Change the assigned role set and clear current application grants?",
							)
						}
					>
						<option value="">None</option>
						{data.roleSets.map((item) => (
							<option key={item.name} value={item.name}>
								{item.name}
							</option>
						))}
					</select>
				</label>
				{current && (
					<>
						<SearchField
							value={search}
							placeholder="Find a member…"
							onChange={(value) => {
								setSearch(value);
								setOffset(0);
							}}
						/>
						<StateMessage
							loading={members.isPending}
							error={members.error}
							empty={members.data?.members.length === 0}
						>
							No matching members.
						</StateMessage>
						{members.data?.members.map((member) => (
							<label key={member.id} className="grid gap-1">
								{member.email}
								<select
									disabled={query.isPlaceholderData}
									className={field}
									value={
										data.grants.find((grant) => grant.memberId === member.id)
											?.role ?? ""
									}
									onChange={(event) =>
										void save({
											action: "grant",
											organizationId,
											memberId: member.id,
											roleSet: current.name,
											role: event.target.value || null,
										})
									}
								>
									<option value="">No application role</option>
									{Object.keys(current.roles).map((role) => (
										<option key={role} value={role}>
											{role}
										</option>
									))}
								</select>
							</label>
						))}
						{members.data && (
							<Pagination
								total={members.data.total}
								count={members.data.members.length}
								offset={offset}
								busy={busy || members.isFetching}
								onOffset={setOffset}
							/>
						)}
					</>
				)}
			</div>
			<details className="border-t pt-4">
				<summary className="cursor-pointer font-medium">
					Define project role sets
				</summary>
				<p className="my-3 text-xs text-muted-foreground">
					Use lowercase names and permissions under app. Changes apply across
					the project.
				</p>
				<label className="grid gap-1">
					Edit set
					<select
						className={field}
						value={edit}
						onChange={(event) => setEdit(event.target.value)}
					>
						<option value="">New role set</option>
						{data.roleSets.map((item) => (
							<option key={item.name} value={item.name}>
								{item.name}
							</option>
						))}
					</select>
				</label>
				<form
					key={edit}
					className="mt-3 grid gap-3"
					onSubmit={(event) => submit(event, true)}
				>
					<label className="grid gap-1">
						Role set name
						<input
							className={field}
							required
							name="name"
							maxLength={48}
							placeholder="reports"
							readOnly={Boolean(edit)}
							defaultValue={edit}
						/>
					</label>
					<label className="grid gap-1">
						Roles and permissions (JSON)
						<textarea
							className={field + " font-mono"}
							required
							name="roles"
							rows={8}
							spellCheck={false}
							defaultValue={JSON.stringify(editing?.roles ?? example, null, 2)}
						/>
					</label>
					<Button variant="outline" size="sm">
						Save project role set
					</Button>
				</form>
			</details>
		</fieldset>
	);
}
