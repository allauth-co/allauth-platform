"use client";

import Link from "next/link";
import { useState } from "react";

type Guide = { href: string; title: string; description: string };

export function GuideSearch({ guides }: { guides: Guide[] }) {
	const [query, setQuery] = useState("");
	const words = query.toLowerCase().trim().split(/\s+/);
	const matches = guides.filter(guide => {
		const text = `${guide.title} ${guide.description}`.toLowerCase();
		return words.every(word => text.includes(word));
	});
	return (
		<section aria-label="Integration guides">
			<label htmlFor="guide-search">Search guides</label>
			<input id="guide-search" type="search" value={query} onChange={event => setQuery(event.target.value)} />
			<ul>
				{matches.map(guide => <li key={guide.href}><Link href={guide.href}>{guide.title}</Link><p>{guide.description}</p></li>)}
			</ul>
			{!matches.length && <p role="status">No guides match your search.</p>}
		</section>
	);
}
