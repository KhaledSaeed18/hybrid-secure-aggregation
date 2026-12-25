import { defineConfig } from "astro/config";
import starlight from "@astrojs/starlight";
import { docsPolicy } from "./scripts/docs-policy.mjs";
import { ADDRESS, REPOSITORY } from "./src/site.mjs";

export default defineConfig({
  site: ADDRESS,
  // simulation.html keeps its address, and a plain file server needs no rules of its own.
  build: { format: "file", inlineStylesheets: "never" },
  // Keep the spaces of the pages exactly as they are written.
  compressHTML: false,
  prefetch: false,
  vite: {
    // No script inside a page: the content security policy would block it.
    build: { assetsInlineLimit: 0 },
    // While the pages are being developed, run_web.py on port 8000 answers with the rounds.
    server: { proxy: { "/rounds": { target: "http://127.0.0.1:8000", changeOrigin: true } } },
  },
  integrations: [
    starlight({
      title: "secagg",
      description: "Documentation of secagg, a hybrid secure aggregation for federated learning.",
      logo: {
        light: "../docs/brand/logo-colour.svg",
        dark: "../docs/brand/logo-on-dark.svg",
        replacesTitle: true,
      },
      favicon: "/favicon.svg",
      customCss: ["./src/styles/docs.css"],
      social: [{ icon: "github", label: "Source code on GitHub", href: REPOSITORY }],
      sidebar: [
        { label: "Overview", slug: "docs" },
        { label: "Simulation", link: "/simulation.html" },
        {
          label: "Reference",
          items: [
            { label: "Protocol design", slug: "docs/reference/design-spec" },
            { label: "Security properties", slug: "docs/reference/security" },
            { label: "Module interfaces", slug: "docs/reference/interfaces" },
          ],
        },
      ],
    }),
    docsPolicy(),
  ],
});
