import { readdir, readFile } from "node:fs/promises";
import { join } from "node:path";
import matter from "gray-matter";
import { cache } from "react";

const directory = join(process.cwd(), "content", "docs", "integrations");

export const publicGuides = cache(async () => {
	const names = (await readdir(directory)).filter(name => /^allauth-[a-z0-9-]+\.mdx$/.test(name));
	const guides = await Promise.all(names.map(async name => {
		const { content, data } = matter(await readFile(join(directory, name), "utf8"));
		if (typeof data.title !== "string" || typeof data.description !== "string") {
			throw new Error(`Missing guide metadata in ${name}`);
		}
		const slug = name.slice(0, -4);
		return { slug, href: `/docs/integrations/${slug}`, title: data.title, description: data.description, content };
	}));
	return guides.sort((left, right) => left.title.localeCompare(right.title));
});
