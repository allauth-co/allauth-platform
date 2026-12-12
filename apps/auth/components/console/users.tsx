"use client";

import { useQuery, useQueryClient } from "@tanstack/react-query";
import { ArrowDown, Columns3, Plus, ShieldCheck } from "lucide-react";
import { useSearchParams } from "next/navigation";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import { AppSelect, AppSelectOption } from "@/components/ui/app-select";
import { Button } from "@/components/ui/button";
import {
	defaultPasswordPolicy,
	passwordPolicyDescription,
	passwordPolicyError,
} from "@/lib/auth-policy/password";
import type { AuthPolicy } from "@/lib/auth-policy/policy";
import { supportSessionHref } from "@/lib/console/support-session";
import type { ControlEvent } from "@/lib/control/types";
import {
	getManagementClient,
	projectManagementPath,
} from "@/lib/management-client";
import { UserActivityCalendar } from "./analytics-history";
import {
	Badge,
	CopyValue,
	DateText,
	DetailPanel,
	Identity,
	managementRequest,
	PageHeading,
	Pagination,
	SearchField,
	StateMessage,
} from "./common";
import { PlatformWorkspaceDirectory } from "./platform-workspace-directory";
import { UserOrganizationMembership } from "./user-organization-membership";
export interface ConsoleUser {
	id: string;
	name: string;
	email: string;
	image?: string | null;
	emailVerified: boolean;
	role?: string | null;
	banned?: boolean;
	banReason?: string | null;
	createdAt: string;
	updatedAt: string;
	username?: string | null;
	displayUsername?: string | null;
	twoFactorEnabled: boolean;
	isAnonymous: boolean;
	lastSignInAt?: string | null;
	activeSessionCount: number;
	publicMetadata?: Record<string, unknown>;
}
interface UserList {
	users: ConsoleUser[];
	total: number;
	limit: number;
	offset: number;
	lastSignInHistory: string;
}
const detailCollections = {
	Profile: "accounts",
	Organizations: "memberships",
	Sessions: "sessions",
	Activity: "recentEvents",
} as const;
type DetailCollection =
	(typeof detailCollections)[keyof typeof detailCollections];
const detailSearch: Record<DetailCollection, string> = {
	accounts: "Search linked methods…",
	memberships: "Search organizations or roles…",
	sessions: "Search sessions…",
	recentEvents: "Search event type or outcome…",
};
interface UserDetail {
	pagination?: Record<
		DetailCollection,
		{ total: number; limit: number; offset: number }
	>;
	user: ConsoleUser;
	accounts: { id: string; providerId: string; createdAt: string }[];
	sessions: {
		id: string;
		createdAt: string;
		expiresAt: string;
		ipAddress?: string;
		userAgent?: string;
		impersonatedBy?: string;
	}[];
	memberships: {
		id: string;
		role: string;
		createdAt: string;
		organizationId: string;
		name: string;
		slug: string;
		logo?: string;
		directoryManaged?: boolean;
	}[];
	recentEvents: ControlEvent[];
	passkeyCount: number;
}
const hasAdmin = (role?: string | null) =>
	role?.split(",").some((value) => value.trim() === "admin") ?? false;
export function ConsoleUsers({ project }: { project?: string }) {
	const platform = project === undefined;
	const createdLabel = platform ? "Account created" : "Joined";
	const searchParams = useSearchParams();
	const [search, setSearch] = useState("");
	const [offset, setOffset] = useState(0);
	const [status, setStatus] = useState("all");
	const [role, setRole] = useState("all");
	const requestedMfa = searchParams.get("mfa");
	const initialMfa =
		requestedMfa === "enrolled" || requestedMfa === "unenrolled"
			? requestedMfa
			: "all";
	const [mfa, setMfa] = useState<string>(initialMfa);
	useEffect(() => {
		setMfa(initialMfa);
		setOffset(0);
	}, [initialMfa]);
	const [sort, setSort] = useState("createdAt");
	const [direction, setDirection] = useState("desc");
	const [selected, setSelected] = useState<string | undefined>(
		searchParams.get("selected") || undefined,
	);
	const [creating, setCreating] = useState(false);
	const [busy, setBusy] = useState(false);
	const [columns, setColumns] = useState([
		"username",
		"status",
		"lastSignInAt",
		"createdAt",
	]);
	const [draft, setDraft] = useState({ name: "", email: "", password: "" });
	const cache = useQueryClient();
	const client = getManagementClient(project);
	const requestedUser = searchParams.get("selected");
	useEffect(() => setSelected(requestedUser || undefined), [requestedUser]);
	const params = new URLSearchParams({
		search,
		status,
		role,
		...(mfa === "all" ? {} : { mfa }),
		sort,
		direction,
		offset: String(offset),
		limit: "25",
	});
	const query = useQuery({
		queryKey: ["console-users", project ?? null, params.toString()],
		queryFn: ({ signal }) =>
			managementRequest<UserList>(
				projectManagementPath(`/api/admin/users?${params}`, project),
				{ signal },
			),
	});
	const configuration = useQuery({
		queryKey: ["console-configuration", project ?? null],
		queryFn: ({ signal }) =>
			managementRequest<{ policy: AuthPolicy }>(
				projectManagementPath("/api/admin/configuration", project),
				{ signal },
			),
		enabled: creating,
	});
	const passwordPolicy =
		configuration.data?.policy.passwordPolicy || defaultPasswordPolicy;
	const run = async (
		action: () => Promise<{ error?: { message?: string } | null }>,
		message: string,
	) => {
		setBusy(true);
		try {
			const result = await action();
			if (result.error) throw new Error(result.error.message);
			toast.success(message);
			await cache.invalidateQueries({
				queryKey: ["console-users", project ?? null],
			});
			await cache.invalidateQueries({
				queryKey: ["console-user", project ?? null],
			});
			return true;
		} catch (error) {
			toast.error(
				error instanceof Error ? error.message : "The action failed.",
			);
			return false;
		} finally {
			setBusy(false);
		}
	};
	const changeSort = (value: string) => {
		if (sort === value) setDirection(direction === "desc" ? "asc" : "desc");
		else {
			setSort(value);
			setDirection("desc");
		}
		setOffset(0);
	};
	return (
		<>
			<PageHeading
				title={platform ? "AllAuth accounts" : "Users"}
				description={
					platform
						? "See who has an AllAuth account and which workspaces they can access."
						: "Explore identities, authentication methods and account access."
				}
			>
				<Button
					type="button"
					className="console-primary"
					onClick={() => setCreating(true)}
				>
					<Plus size={15} className="mr-2" />
					Create user
				</Button>
			</PageHeading>
			<div className="console-toolbar">
				<div className="console-toolbar-group">
					<SearchField
						value={search}
						onChange={(value) => {
							setSearch(value);
							setOffset(0);
						}}
						placeholder="Search name, email or username…"
					/>
					<ColumnsMenu
						columns={columns}
						onChange={setColumns}
						options={[
							["username", "Username"],
							["status", "Status"],
							["role", "Role"],
							["lastSignInAt", "Last signed in"],
							["createdAt", createdLabel],
							["mfa", "MFA"],
							["sessions", "Sessions"],
						]}
					/>
					<AppSelect
						aria-label="Filter account status"
						className="console-select"
						value={status}
						onValueChange={(selection) => {
							setStatus(selection);
							setOffset(0);
						}}
					>
						<AppSelectOption value="all">All statuses</AppSelectOption>
						<AppSelectOption value="verified">Verified</AppSelectOption>
						<AppSelectOption value="unverified">Unverified</AppSelectOption>
						<AppSelectOption value="banned">Banned</AppSelectOption>
					</AppSelect>
					<AppSelect
						aria-label="Filter user role"
						className="console-select"
						value={role}
						onValueChange={(selection) => {
							setRole(selection);
							setOffset(0);
						}}
					>
						<AppSelectOption value="all">All roles</AppSelectOption>
						<AppSelectOption value="admin">
							{project ? "Project administrators" : "Platform administrators"}
						</AppSelectOption>
						<AppSelectOption value="user">Users</AppSelectOption>
					</AppSelect>
					<AppSelect
						aria-label="Filter MFA enrollment"
						className="console-select"
						value={mfa}
						onValueChange={(selection) => {
							setMfa(selection);
							setOffset(0);
						}}
					>
						<AppSelectOption value="all">All MFA states</AppSelectOption>
						<AppSelectOption value="enrolled">MFA enrolled</AppSelectOption>
						<AppSelectOption value="unenrolled">
							MFA not enrolled
						</AppSelectOption>
					</AppSelect>
				</div>
			</div>
			<div className="console-table-wrap">
				<table className="console-table">
					<thead>
						<tr>
							<th>
								<button type="button" onClick={() => changeSort("name")}>
									User
									{sort === "name" && (
										<ArrowDown
											size={12}
											className={`inline ml-2 ${direction === "asc" ? "rotate-180" : ""}`}
										/>
									)}
								</button>
							</th>
							{columns.includes("username") && <th>Username</th>}
							{columns.includes("status") && <th>Status</th>}
							{columns.includes("role") && <th>Role</th>}
							{columns.includes("lastSignInAt") && (
								<th>
									<button
										type="button"
										onClick={() => changeSort("lastSignInAt")}
									>
										Last signed in
										{sort === "lastSignInAt" && (
											<ArrowDown size={12} className="inline ml-2" />
										)}
									</button>
								</th>
							)}
							{columns.includes("createdAt") && (
								<th>
									<button type="button" onClick={() => changeSort("createdAt")}>
										{createdLabel}
										{sort === "createdAt" && (
											<ArrowDown size={12} className="inline ml-2" />
										)}
									</button>
								</th>
							)}
							{columns.includes("mfa") && <th>MFA</th>}
							{columns.includes("sessions") && <th>Sessions</th>}
						</tr>
					</thead>
					<tbody>
						{query.data?.users.map((user) => (
							<tr key={user.id}>
								<td>
									<button
										type="button"
										className="text-left"
										onClick={() => setSelected(user.id)}
									>
										<Identity
											name={user.name}
											email={user.email}
											image={user.image}
										/>
									</button>
								</td>
								{columns.includes("username") && (
									<td className="text-muted-foreground">
										{user.displayUsername || user.username || "—"}
									</td>
								)}
								{columns.includes("status") && (
									<td>
										<Badge
											tone={
												user.banned
													? "danger"
													: user.emailVerified
														? "success"
														: "neutral"
											}
										>
											{user.banned
												? "Banned"
												: user.emailVerified
													? "Verified"
													: "Unverified"}
										</Badge>
										{user.isAnonymous && <Badge>Guest</Badge>}
									</td>
								)}
								{columns.includes("role") && (
									<td>
										{hasAdmin(user.role)
											? project
												? "Project administrator"
												: "Platform administrator"
											: "User"}
									</td>
								)}
								{columns.includes("lastSignInAt") && (
									<td>
										<DateText value={user.lastSignInAt} time />
									</td>
								)}
								{columns.includes("createdAt") && (
									<td>
										<DateText value={user.createdAt} />
									</td>
								)}
								{columns.includes("mfa") && (
									<td>
										{user.twoFactorEnabled ? (
											<ShieldCheck
												size={16}
												className="text-green-600"
												aria-label="MFA enabled"
											/>
										) : (
											"—"
										)}
									</td>
								)}
								{columns.includes("sessions") && (
									<td>{user.activeSessionCount}</td>
								)}
							</tr>
						))}
					</tbody>
				</table>
				<StateMessage
					loading={query.isPending}
					error={query.error}
					empty={query.data?.users.length === 0}
				>
					No users match these filters.
				</StateMessage>
			</div>
			{query.data && (
				<>
					<Pagination
						total={query.data.total}
						offset={offset}
						count={query.data.users.length}
						onOffset={setOffset}
						busy={query.isFetching}
					/>
					<p className="text-[10px] text-muted-foreground mt-4">
						Last sign-in uses recorded events within audit retention. A dash
						means no retained sign-in event.
					</p>
				</>
			)}
			{creating && (
				<DetailPanel title="Create user" onClose={() => setCreating(false)}>
					<form
						className="console-form"
						onSubmit={(event) => {
							event.preventDefault();
							if (
								!configuration.data ||
								configuration.isPending ||
								configuration.error
							)
								return;
							const error = passwordPolicyError(draft.password, passwordPolicy);
							if (error) {
								toast.error(error);
								return;
							}
							void run(
								() => client.admin.createUser({ ...draft, role: "user" }),
								"User created",
							).then((ok) => {
								if (ok) {
									setCreating(false);
									setDraft({ name: "", email: "", password: "" });
								}
							});
						}}
					>
						{[
							["name", "Name", "text"],
							["email", "Email address", "email"],
							["password", "Initial password", "password"],
						].map(([key, label, type]) => (
							<div key={key}>
								<label htmlFor={`create-user-${key}`}>{label}</label>
								<input
									id={`create-user-${key}`}
									type={type}
									required
									minLength={key === "password" ? passwordPolicy.minLength : 1}
									maxLength={
										key === "password"
											? passwordPolicy.maxLength
											: key === "email"
												? 320
												: 100
									}
									autoComplete={key === "password" ? "new-password" : "off"}
									value={draft[key as keyof typeof draft]}
									onChange={(event) =>
										setDraft({ ...draft, [key]: event.target.value })
									}
								/>
							</div>
						))}
						<p>{passwordPolicyDescription(passwordPolicy)}</p>
						<StateMessage
							loading={configuration.isPending}
							error={configuration.error}
						/>
						<p>
							New users receive the standard user role. Email verification and
							account policies still apply.
						</p>
						<Button
							className="console-primary"
							disabled={
								busy || configuration.isPending || !!configuration.error
							}
						>
							{busy ? "Creating…" : "Create user"}
						</Button>
					</form>
				</DetailPanel>
			)}
			{selected && (
				<UserDrawer
					key={selected}
					project={project}
					userId={selected}
					busy={busy}
					run={run}
					onClose={() => setSelected(undefined)}
				/>
			)}
		</>
	);
}
export function ColumnsMenu({
	columns,
	onChange,
	options,
}: {
	columns: string[];
	onChange: (columns: string[]) => void;
	options: readonly (readonly [string, string])[];
}) {
	return (
		<details className="console-columns">
			<summary>
				<Columns3 size={14} />
				Columns
			</summary>
			<div className="console-columns-menu">
				{options.map(([key, label]) => (
					<label key={key}>
						<input
							type="checkbox"
							checked={columns.includes(key)}
							onChange={(event) =>
								onChange(
									event.target.checked
										? [...columns, key]
										: columns.filter((value) => value !== key),
								)
							}
						/>
						{label}
					</label>
				))}
			</div>
		</details>
	);
}
function UserDrawer({
	project,
	userId,
	busy,
	run,
	onClose,
}: {
	project?: string;
	userId: string;
	busy: boolean;
	run: (
		action: () => Promise<{ error?: { message?: string } | null }>,
		message: string,
	) => Promise<boolean>;
	onClose: () => void;
}) {
	const searchParams = useSearchParams();
	const client = getManagementClient(project);
	const platform = project === undefined;
	const tabs = [
		"Profile",
		...(platform ? (["Workspace access"] as const) : []),
		"Organizations",
		"Sessions",
		"Activity",
	] as const;
	const [tab, setTab] = useState<(typeof tabs)[number]>("Profile");
	const [search, setSearch] = useState("");
	const [offset, setOffset] = useState(0);
	const collection =
		tab === "Workspace access" ? undefined : detailCollections[tab];
	const params = collection
		? "?" +
			new URLSearchParams({
				collection,
				search,
				offset: String(offset),
				limit: "25",
			})
		: "";
	const query = useQuery<UserDetail>({
		queryKey: ["console-user", project ?? null, userId, params],
		placeholderData: (previous, priorQuery) =>
			priorQuery?.queryKey[1] === (project ?? null) &&
			priorQuery.queryKey[2] === userId
				? previous
				: undefined,
		queryFn: ({ signal }) =>
			managementRequest<UserDetail>(
				projectManagementPath(
					`/api/admin/users/${encodeURIComponent(userId)}${params}`,
					project,
				),
				{ signal },
			),
	});
	const data = query.isError ? undefined : query.data;
	const page =
		collection && !query.isPlaceholderData
			? data?.pagination?.[collection]
			: undefined;
	useEffect(() => {
		if (page && offset > 0 && offset >= page.total)
			setOffset(
				Math.max(0, Math.ceil(page.total / page.limit) - 1) * page.limit,
			);
	}, [page, offset]);
	const pagination = page &&
		collection &&
		data &&
		(page.total > page.limit || offset > 0) && (
			<Pagination
				total={page.total}
				offset={page.offset}
				limit={page.limit}
				count={data[collection].length}
				onOffset={setOffset}
				busy={query.isFetching}
			/>
		);
	const [publicMetadata, setPublicMetadata] = useState("");
	const [privateMetadata, setPrivateMetadata] = useState("");
	return (
		<DetailPanel wide title="User details" onClose={onClose}>
			<StateMessage loading={query.isPending} error={query.error} />
			{data && (
				<>
					<div className="flex justify-between gap-4 items-start">
						<Identity
							name={data.user.name}
							email={data.user.email}
							image={data.user.image}
						/>
						<Badge
							tone={
								data.user.banned
									? "danger"
									: data.user.emailVerified
										? "success"
										: "neutral"
							}
						>
							{data.user.banned
								? "Banned"
								: data.user.emailVerified
									? "Verified"
									: "Unverified"}
						</Badge>
					</div>
					<div className="console-id mt-4 max-w-none">
						{userId}
						<CopyValue value={userId} label="Copy user ID" />
					</div>
					<div className="console-subtabs mt-6">
						{tabs.map((value) => (
							<button
								type="button"
								data-active={tab === value}
								aria-pressed={tab === value}
								key={value}
								onClick={() => {
									if (value === tab) return;
									setTab(value);
									setSearch("");
									setOffset(0);
								}}
							>
								{value}
							</button>
						))}
					</div>
					{tab === "Activity" && (
						<>
							{data.user.isAnonymous ? (
								<p className="text-xs mb-4">
									Guest activity is excluded from analytics.
								</p>
							) : (
								<UserActivityCalendar project={project} userId={userId} />
							)}
							<h3 className="font-medium mb-3">Recent audit events</h3>
						</>
					)}
					{collection && (
						<SearchField
							value={search}
							onChange={(value) => {
								setSearch(value);
								setOffset(0);
							}}
							placeholder={detailSearch[collection]}
						/>
					)}
					<StateMessage loading={query.isPlaceholderData} />
					{!query.isPlaceholderData && tab === "Profile" && (
						<>
							<dl className="console-definition">
								<dt>Username</dt>
								<dd>
									{data.user.displayUsername || data.user.username || "—"}
								</dd>
								<dt>{platform ? "Account created" : "Joined"}</dt>
								<dd>
									<DateText value={data.user.createdAt} />
								</dd>
								<dt>Last signed in</dt>
								<dd>
									<DateText value={data.user.lastSignInAt} time />
								</dd>
								<dt>Authentication</dt>
								<dd>
									{data.accounts
										.map((account) => account.providerId)
										.join(", ") ||
										(search ? "No matching methods" : "No linked methods")}
									{pagination}
								</dd>
								<dt>MFA</dt>
								<dd>
									{data.user.twoFactorEnabled ? "Enabled" : "Not enrolled"}
								</dd>
								<dt>Passkeys</dt>
								<dd>{data.passkeyCount}</dd>
								<dt>Role</dt>
								<dd>
									<AppSelect
										className="console-select"
										aria-label="User role"
										value={hasAdmin(data.user.role) ? "admin" : "user"}
										disabled={busy}
										onValueChange={(selection) => {
											const role = selection as "admin" | "user";
											if (
												window.confirm(
													`Set ${data.user.email}'s role to ${role}?`,
												)
											)
												void run(
													() => client.admin.setRole({ userId, role }),
													"User role updated",
												);
										}}
									>
										<AppSelectOption value="user">User</AppSelectOption>
										<AppSelectOption value="admin">
											{project
												? "Project administrator"
												: "Platform administrator"}
										</AppSelectOption>
									</AppSelect>
								</dd>
							</dl>
							<section className="console-detail-section">
								<h3>Metadata</h3>
								<p className="text-xs text-muted-foreground mb-3">
									Public metadata is visible to the user. A populated field
									replaces the app’s fields in that object. Leave it blank to
									preserve them. AllAuth keeps import records automatically.
								</p>
								<form
									className="console-form"
									onSubmit={(event) => {
										event.preventDefault();
										void run(async () => {
											const payload: Record<string, unknown> = {};
											for (const [key, value] of [
												["publicMetadata", publicMetadata],
												["privateMetadata", privateMetadata],
											]) {
												if (!value.trim()) continue;
												const parsed: unknown = JSON.parse(value);
												if (
													!parsed ||
													typeof parsed !== "object" ||
													Array.isArray(parsed)
												)
													throw new Error("Metadata must be a JSON object.");
												payload[key] = parsed;
											}
											if (!Object.keys(payload).length)
												throw new Error("Enter metadata to save.");
											await managementRequest(
												projectManagementPath(
													`/api/admin/users/${encodeURIComponent(userId)}/metadata`,
													project,
												),
												{ method: "PATCH", body: JSON.stringify(payload) },
											);
											return {};
										}, "Metadata updated");
									}}
								>
									<div>
										<label htmlFor="user-public-metadata">
											Public metadata
										</label>
										<textarea
											id="user-public-metadata"
											className="font-mono text-xs"
											rows={4}
											placeholder={JSON.stringify(
												data.user.publicMetadata || {},
												null,
												2,
											)}
											value={publicMetadata}
											onChange={(event) =>
												setPublicMetadata(event.target.value)
											}
										/>
									</div>
									<div>
										<label htmlFor="user-private-metadata">
											Private metadata
										</label>
										<textarea
											id="user-private-metadata"
											className="font-mono text-xs"
											rows={3}
											value={privateMetadata}
											onChange={(event) =>
												setPrivateMetadata(event.target.value)
											}
											placeholder="Existing private metadata is not displayed."
										/>
									</div>
									<Button type="submit" variant="outline" disabled={busy}>
										Save metadata
									</Button>
								</form>
							</section>
							<section className="console-detail-section">
								<h3>Access management</h3>
								{data.user.banReason && (
									<p className="text-xs text-muted-foreground mb-4">
										Ban reason: {data.user.banReason}
									</p>
								)}
								<div className="flex flex-wrap gap-2">
									<Button
										type="button"
										variant="outline"
										size="sm"
										disabled={busy}
										onClick={() => {
											if (
												window.confirm(
													`Revoke all sessions for ${data.user.email}?`,
												)
											)
												void run(
													() => client.admin.revokeUserSessions({ userId }),
													"Sessions revoked",
												);
										}}
									>
										Revoke all sessions
									</Button>
									{project && (
										<Button
											type="button"
											variant="outline"
											size="sm"
											disabled={
												busy ||
												!data.user.emailVerified ||
												Boolean(data.user.banned || data.user.isAnonymous)
											}
											onClick={() => {
												if (
													window.confirm(
														`Revoke all sessions for ${data.user.email} and require a password reset? They must use Forgot password to request a recovery email before signing in again.`,
													)
												)
													void run(
														() => client.admin.requirePasswordReset({ userId }),
														"Sessions revoked. Password reset required.",
													);
											}}
										>
											Require password reset
										</Button>
									)}
									<Button
										type="button"
										variant="outline"
										size="sm"
										disabled={
											busy || hasAdmin(data.user.role) || data.user.banned
										}
										onClick={() => {
											if (
												window.confirm(
													`Start a support session as ${data.user.email}?`,
												)
											)
												void run(
													() => client.admin.impersonateUser({ userId }),
													"Support session started",
												).then((ok) => {
													if (ok)
														window.location.assign(
															supportSessionHref(
																project,
																searchParams.get("workspace") || undefined,
																userId,
															),
														);
												});
										}}
									>
										Impersonate user
									</Button>
									<Button
										type="button"
										variant="outline"
										size="sm"
										disabled={busy}
										onClick={() => {
											if (data.user.banned)
												void run(
													() => client.admin.unbanUser({ userId }),
													"User unbanned",
												);
											else {
												const reason = window.prompt(
													`Reason for banning ${data.user.email}:`,
												);
												if (reason !== null)
													void run(
														() =>
															client.admin.banUser({
																userId,
																banReason: reason,
															}),
														"User banned",
													);
											}
										}}
									>
										{data.user.banned ? "Unban user" : "Ban user"}
									</Button>
									<Button
										type="button"
										variant="outline"
										size="sm"
										className="text-destructive"
										disabled={busy}
										onClick={() => {
											if (
												window.confirm(
													`Permanently delete ${data.user.email}? This cannot be undone.`,
												)
											)
												void run(
													() => client.admin.removeUser({ userId }),
													"User deleted",
												).then((ok) => {
													if (ok) onClose();
												});
										}}
									>
										Delete user
									</Button>
								</div>
							</section>
						</>
					)}
					{platform && tab === "Workspace access" && (
						<PlatformWorkspaceDirectory accountId={userId} />
					)}
					{!query.isPlaceholderData && tab === "Organizations" && (
						<>
							<StateMessage empty={!data.memberships.length}>
								{search
									? "No matching memberships."
									: "This user has no organization memberships."}
							</StateMessage>
							{data.memberships.map((member) => (
								<UserOrganizationMembership
									key={member.id}
									project={project}
									member={member}
									busy={busy}
									run={run}
								/>
							))}
							{pagination}
						</>
					)}
					{!query.isPlaceholderData && tab === "Sessions" && (
						<>
							<p className="text-xs text-muted-foreground mb-4">
								{data.user.activeSessionCount} active sessions.{" "}
								{search && page ? `${page.total} matching. ` : ""}Session
								credentials are never displayed.
							</p>
							{data.sessions.map((session) => (
								<div key={session.id} className="border-b py-4 space-y-2">
									<div className="flex justify-between">
										<span className="console-id">{session.id}</span>
										<Badge>{session.impersonatedBy ? "Support" : "User"}</Badge>
									</div>
									<p className="text-xs break-words">
										{session.userAgent || "Unknown device"}
									</p>
									<p className="text-xs text-muted-foreground">
										{session.ipAddress || "No IP recorded"} · Expires{" "}
										<DateText value={session.expiresAt} time />
									</p>
								</div>
							))}
							{pagination}
							<Button
								type="button"
								variant="outline"
								disabled={busy || !data.user.activeSessionCount}
								className="mt-5"
								onClick={() => {
									if (window.confirm("Revoke all of this user's sessions?"))
										void run(
											() => client.admin.revokeUserSessions({ userId }),
											"Sessions revoked",
										);
								}}
							>
								Revoke all sessions
							</Button>
						</>
					)}
					{!query.isPlaceholderData && tab === "Activity" && (
						<>
							<StateMessage empty={!data.recentEvents.length}>
								{search
									? "No matching events."
									: "No recent events for this user."}
							</StateMessage>
							{data.recentEvents.map((event) => (
								<div key={event.id} className="border-b py-4">
									<div className="flex justify-between gap-3">
										<span className="font-mono text-xs">{event.type}</span>
										<Badge
											tone={event.outcome === "success" ? "success" : "danger"}
										>
											{event.outcome}
										</Badge>
									</div>
									<p className="text-xs text-muted-foreground mt-2">
										<DateText value={event.createdAt} time /> ·{" "}
										{event.ipAddress || "IP not recorded"}
									</p>
								</div>
							))}
							{pagination}
						</>
					)}
				</>
			)}
		</DetailPanel>
	);
}
