"use client";

import { useEffect, useState } from "react";
import { Button } from "@/components/ui/button";
import type { previewApplicationRemoval } from "@/lib/workspaces/application-removal";
import { DetailPanel, managementRequest } from "./common";
import type { ConsoleWorkspace } from "./workspace-client";

type Preview = Awaited<ReturnType<typeof previewApplicationRemoval>>;
type Target = Pick<Preview, "workspaceId" | "applicationId">;

/** Platform administration alone does not grant ownership of a workspace. */
export function canRemoveApplications(
	workspace?: Pick<ConsoleWorkspace, "role" | "protected" | "ownsWorkspace">,
) {
	return (
		!!workspace &&
		!workspace.protected &&
		(workspace.role === "owner" || workspace.ownsWorkspace === true)
	);
}

/** Show a fresh server preview before accepting explicit whole-application removal. */
export function ApplicationRemovalPanel({
	target,
	onClose,
	onRemoved,
}: {
	target: Target;
	onClose: () => void;
	onRemoved: () => void;
}) {
	const path = `/api/workspaces/${encodeURIComponent(target.workspaceId)}/applications/${encodeURIComponent(target.applicationId)}`;
	const [preview, setPreview] = useState<Preview>();
	const [confirmation, setConfirmation] = useState("");
	const [error, setError] = useState("");
	const [busy, setBusy] = useState(false);
	useEffect(() => {
		const controller = new AbortController();
		const { signal } = controller;
		setPreview(undefined);
		setConfirmation("");
		setError("");
		void managementRequest<Preview>(path, { signal })
			.then((result) => {
				if (signal.aborted) return;
				if (
					result.workspaceId !== target.workspaceId ||
					result.applicationId !== target.applicationId
				)
					throw new Error(
						"The selected application changed. Close the panel and try again.",
					);
				setPreview(result);
			})
			.catch((cause: unknown) => {
				if (!signal.aborted)
					setError(
						cause instanceof Error
							? cause.message
							: "Could not check this application.",
					);
			});
		return () => controller.abort();
	}, [path, target.workspaceId, target.applicationId]);
	const remove = async () => {
		if (busy || !preview || preview.blocked || confirmation !== preview.name)
			return;
		setBusy(true);
		try {
			await managementRequest(path, {
				method: "DELETE",
				body: JSON.stringify({ confirmation, revision: preview.revision }),
			});
			onRemoved();
		} catch (cause) {
			setPreview(undefined);
			setError(
				cause instanceof Error
					? cause.message
					: "Could not remove this application.",
			);
		} finally {
			setBusy(false);
		}
	};
	return (
		<DetailPanel
			title="Remove application"
			onClose={() => {
				if (!busy) onClose();
			}}
		>
			{error && <p role="alert">{error}</p>}
			{!preview && !error && <p role="status">Checking all environments…</p>}
			{preview && (
				<>
					<h3 className="break-words font-medium">{preview.name}</h3>
					<ul className="my-4 space-y-2 text-sm">
						{preview.environments.map((item) => (
							<li key={item.slug} className="break-all">
								{item.environment === "development"
									? "Development"
									: "Production"}{" "}
								· <code>{item.slug}</code>
							</li>
						))}
					</ul>
					{preview.blocked ? (
						<p role="status">
							Only unused applications can be removed. {preview.blocked}
						</p>
					) : (
						<form
							className="console-form"
							onSubmit={(event) => {
								event.preventDefault();
								void remove();
							}}
						>
							<p className="console-panel-intro">
								This permanently removes every listed environment and its
								integration key. These environment identifiers stay reserved.
								This cannot be undone.
							</p>
							<div>
								<label htmlFor="confirm-application-removal">
									Type <strong>{preview.name}</strong> to confirm
								</label>
								<input
									id="confirm-application-removal"
									value={confirmation}
									onChange={(event) => setConfirmation(event.target.value)}
									autoComplete="off"
									disabled={busy}
									required
								/>
							</div>
							<Button
								type="submit"
								variant="destructive"
								disabled={busy || confirmation !== preview.name}
							>
								{busy ? "Removing…" : "Permanently remove application"}
							</Button>
						</form>
					)}
				</>
			)}
			<Button
				type="button"
				className="mt-4"
				variant="outline"
				onClick={onClose}
				disabled={busy}
			>
				Cancel
			</Button>
		</DetailPanel>
	);
}
