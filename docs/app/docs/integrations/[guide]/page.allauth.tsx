import { notFound } from "next/navigation";
import Markdown from "react-markdown";
import remarkGfm from "remark-gfm";
import { createMetadata } from "@/lib/metadata";
import { publicGuides } from "@/lib/public-guides";

export const dynamicParams = false;
type Props = { params: Promise<{ guide: string }> };

export async function generateStaticParams() {
	return (await publicGuides()).map(({ slug }) => ({ guide: slug }));
}

async function readGuide(params: Props["params"]) {
	const { guide } = await params;
	return (await publicGuides()).find(item => item.slug === guide) ?? notFound();
}

export async function generateMetadata({ params }: Props) {
	const { title, description, href } = await readGuide(params);
	return createMetadata({ title, description, alternates: { canonical: href, types: { "text/markdown": href + ".md" } } });
}

export default async function Guide({ params }: Props) {
	const guide = await readGuide(params);
	return <main><article><h1>{guide.title}</h1><p>{guide.description}</p>
		<Markdown remarkPlugins={[remarkGfm]}>{guide.content}</Markdown>
	</article></main>;
}
