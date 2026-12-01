import { publicGuides } from "@/lib/public-guides";

export const dynamic = "force-static";
export const dynamicParams = false;

export async function generateStaticParams() {
	return (await publicGuides()).map(({ slug }) => ({ guide: slug }));
}

export async function GET(_request: Request, context: { params: Promise<{ guide: string }> }) {
	const { guide } = await context.params;
	const item = (await publicGuides()).find(entry => entry.slug === guide);
	if (!item) return new Response(null, { status: 404 });
	return new Response(`# ${item.title}\n\n${item.description}\n\n${item.content}`, { headers: { "content-type": "text/markdown; charset=utf-8" } });
}
