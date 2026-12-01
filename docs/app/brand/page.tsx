import Image from "next/image";
import type { Metadata } from "next";
import { brandAssetPaths } from "@/lib/brand-assets";
import { createMetadata } from "@/lib/metadata";

export const metadata: Metadata = createMetadata({
	title: "AllAuth brand assets",
	description: "Download the AllAuth icon and wordmark.",
});

const assets = [
	{ name: "Icon", width: 64, height: 64, ...brandAssetPaths.mark },
	{ name: "Wordmark", width: 240, height: 60, ...brandAssetPaths.wordmark },
];

export default function BrandPage() {
	return (
		<main
			id="main-content"
			className="mx-auto max-w-3xl space-y-8 px-6 pt-24 pb-16"
		>
			<h1 className="text-4xl font-semibold tracking-tight">
				AllAuth brand assets
			</h1>
			<div className="grid gap-5 sm:grid-cols-2">
				{assets.map(({ name, width, height, png, svg }) => (
					<section key={name} className="space-y-4 rounded-lg border p-5">
						<h2 className="text-xl font-medium">{name}</h2>
						<div className="grid h-28 place-items-center rounded-md bg-white px-3">
							<Image
								src={svg}
								width={width}
								height={height}
								alt={`AllAuth ${name.toLowerCase()}`}
								unoptimized
							/>
						</div>
						<div className="flex gap-4">
							<a className="underline underline-offset-4" href={svg} download>
								Download SVG
							</a>
							<a className="underline underline-offset-4" href={png} download>
								Download PNG
							</a>
						</div>
					</section>
				))}
			</div>
		</main>
	);
}
