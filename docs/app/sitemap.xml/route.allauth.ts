import { publicGuides } from "@/lib/public-guides";
import { baseUrl } from "@/lib/metadata";

export const dynamic = "force-static";
export async function GET() {
	const paths = ["/", "/brand", ...(await publicGuides()).map(guide => guide.href)];
	const entries = paths.map(path => `<url><loc>${new URL(path, baseUrl).href}</loc></url>`);
	return new Response(`<?xml version="1.0" encoding="UTF-8"?><urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">${entries.join("")}</urlset>`, { headers: { "content-type": "application/xml; charset=utf-8" } });
}
