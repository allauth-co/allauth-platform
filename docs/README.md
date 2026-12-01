# AllAuth documentation

Run `pnpm --dir docs dev` to preview the site. Run `pnpm --dir docs build` to build it and verify the published routes, indexes and assets. Use `pnpm --dir docs start` to serve the production build. Set `NEXT_PUBLIC_URL` to the site's public origin when deploying outside Vercel.

The guide directory, search, sitemap and machine-readable indexes use the integration guides in `content/docs/integrations/allauth-*.mdx`. Guides keep their existing URLs. Brand downloads are available at `/brand` and developer setup is documented in the [React SDK quickstart](https://allauth.co/sdk/quickstart).

Only App Router files with an `.allauth.tsx` or `.allauth.ts` suffix are published. Earlier framework documentation, marketing pages and source tooling remain in this tree for provenance. See the [third-party notices](../THIRD_PARTY_NOTICES.md).
