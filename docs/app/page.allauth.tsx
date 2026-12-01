import { GuideSearch } from "@/components/public-guides/search";
import { publicGuides } from "@/lib/public-guides";

export default async function Home() {
	const guides = (await publicGuides()).map(({ href, title, description }) => ({ href, title, description }));
	return <main><h1>AllAuth documentation</h1>
		<p>Start with the <a href="https://allauth.co/sdk/quickstart">React SDK quickstart</a> or choose an integration guide.</p>
		<GuideSearch guides={guides} />
	</main>;
}
