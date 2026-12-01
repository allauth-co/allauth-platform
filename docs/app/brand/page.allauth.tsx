import { brandAssetPaths } from "@/lib/brand-assets";
import { createMetadata } from "@/lib/metadata";

export const metadata = createMetadata({
	title: "AllAuth brand assets",
	description: "Download the AllAuth icon and wordmark.",
});

const assets = [
	{ name: "Icon", width: 64, height: 64, ...brandAssetPaths.mark },
	{ name: "Wordmark", width: 240, height: 60, ...brandAssetPaths.wordmark },
];

export default function BrandPage() {
	return <main><h1>AllAuth brand assets</h1>
		<p><a href={brandAssetPaths.archive} download>Download all assets (ZIP)</a></p>
		{assets.map(({ name, width, height, png, svg }) => <section key={name}>
			<h2>{name}</h2>
			<img src={svg} width={width} height={height} alt={`AllAuth ${name.toLowerCase()}`} />
			<p><a href={svg} download>Download SVG</a>{" · "}<a href={png} download>Download PNG</a></p>
		</section>)}
	</main>;
}
