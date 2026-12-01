"use client";

import { Code, Palette, Type } from "lucide-react";
import Link from "next/link";
import type React from "react";
import { useEffect, useState } from "react";
import { toast } from "sonner";
import {
	Popover,
	PopoverAnchor,
	PopoverContent,
} from "@/components/ui/popover";
import { brandAssetPaths } from "@/lib/brand-assets";

interface LogoContextMenuProps {
	logo: React.ReactNode;
}

const itemClassName =
	"flex items-center gap-2 w-full px-2 py-1.5 text-sm rounded-sm hover:bg-accent hover:text-accent-foreground transition-colors cursor-pointer outline-hidden [&_svg]:size-4 [&_svg]:text-muted-foreground";

export default function LogoContextMenu({ logo }: LogoContextMenuProps) {
	const [open, setOpen] = useState(false);

	useEffect(() => {
		const mql = window.matchMedia("(min-width: 1024px)");
		const onChange = () => {
			if (!mql.matches) {
				setOpen(false);
			}
		};
		mql.addEventListener("change", onChange);
		return () => mql.removeEventListener("change", onChange);
	}, []);

	const copySvg = async (svgPath: string, label: string) => {
		try {
			const res = await fetch(svgPath);
			if (!res.ok) {
				throw new Error(`Failed to fetch ${svgPath}`);
			}
			const text = await res.text();
			await navigator.clipboard.writeText(text);
			toast.success("", { description: `${label} copied to clipboard` });
		} catch {
			toast.error("", { description: `Failed to copy ${label} to clipboard` });
		} finally {
			setOpen(false);
		}
	};

	return (
		<Popover open={open} onOpenChange={setOpen}>
			<PopoverAnchor asChild>
				<div
					onContextMenu={(e) => {
						e.preventDefault();
						setOpen(true);
					}}
					className="cursor-pointer"
				>
					{logo}
				</div>
			</PopoverAnchor>
			<PopoverContent align="start" sideOffset={8} className="w-56 p-1">
				<button
					type="button"
					onClick={() => void copySvg(brandAssetPaths.mark.svg, "Logo SVG")}
					className={itemClassName}
				>
					<Code />
					Copy Logo as SVG
				</button>
				<button
					type="button"
					onClick={() =>
						void copySvg(brandAssetPaths.wordmark.svg, "Wordmark SVG")
					}
					className={itemClassName}
				>
					<Type />
					Copy Wordmark as SVG
				</button>
				<div className="-mx-1 my-1 h-px bg-border" />
				<Link
					href="/brand"
					onClick={() => setOpen(false)}
					className={itemClassName}
				>
					<Palette />
					View brand assets
				</Link>
			</PopoverContent>
		</Popover>
	);
}
