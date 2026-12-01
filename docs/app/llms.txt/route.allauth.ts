import { publicGuides } from "@/lib/public-guides";
import { baseUrl } from "@/lib/metadata";

export const dynamic = "force-static";
export async function GET() {
	const links = (await publicGuides()).map(guide => `- [${guide.title}](${new URL("/llms.mdx" + guide.href, baseUrl)}): ${guide.description}`);
	return new Response(["# AllAuth", "", ...links, ""].join("\n"), { headers: { "content-type": "text/plain; charset=utf-8" } });
}
