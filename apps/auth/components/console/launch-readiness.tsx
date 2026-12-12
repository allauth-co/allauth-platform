import Link from "next/link";
import type { LaunchCheck } from "@/lib/features/launch-readiness";

function destination(area: LaunchCheck["area"], scope: string) {
	if (area === "integrations" && !scope) return "/admin/platform/services";
	return "/admin/" + area + scope;
}

/** Report only saved configuration and local validation for the selected environment. */
export function LaunchReadiness({
	checks,
	scope,
	environment,
}: {
	checks: LaunchCheck[];
	scope: string;
	environment?: "production" | "development";
}) {
	const pending = checks.filter((check) => !check.ready);
	const complete = checks.filter((check) => check.ready);
	return (
		<section className="console-card" aria-labelledby="launch-title">
			<div className="console-card-heading">
				<h3 id="launch-title" className="font-semibold">
					Launch readiness
				</h3>
				<span className="text-sm">
					{complete.length} of {checks.length} checks passed
				</span>
			</div>
			<div className="console-card-body space-y-4 text-sm">
				<p className="text-muted-foreground">
					{environment === "development" &&
						"Development settings apply only here. Repeat these checks in Production. "}
					These checks use saved settings and current allowances. Test sign-in,
					email delivery and enabled integrations end to end before launch.
				</p>
				{pending.length > 0 && (
					<ul className="divide-y">
						{pending.map((check) => (
							<li key={check.id} className="py-2">
								<Link
									href={destination(check.area, scope)}
									className="font-medium underline"
								>
									Review {check.label}
								</Link>
								<p className="mt-1 text-muted-foreground">{check.action}</p>
							</li>
						))}
					</ul>
				)}
				{complete.length > 0 && (
					<details>
						<summary className="cursor-pointer font-medium">
							Passed configuration checks ({complete.length})
						</summary>
						<ul className="mt-2 list-disc space-y-1 pl-5 text-muted-foreground">
							{complete.map((check) => (
								<li key={check.id}>{check.label}</li>
							))}
						</ul>
					</details>
				)}
			</div>
		</section>
	);
}
