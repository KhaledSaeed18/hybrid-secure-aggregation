import { defineConfig } from "astro/config";
import { unified } from "@astrojs/markdown-remark";
import starlight from "@astrojs/starlight";
import rehypeKatex from "rehype-katex";
import remarkMath from "remark-math";
import { docsPolicy } from "./scripts/docs-policy.mjs";
import { sidebar } from "./src/sidebar.mjs";
import { ADDRESS, REPOSITORY } from "./src/site.mjs";

export default defineConfig({
  site: ADDRESS,
  // simulation.html keeps its address, and a plain file server needs no rules of its own.
  build: { format: "file", inlineStylesheets: "never" },
  // Keep the spaces of the pages exactly as they are written.
  compressHTML: false,
  prefetch: false,
  // Formulas are written as $...$ and become HTML and MathML during the build.
  markdown: {
    processor: unified({
      remarkPlugins: [remarkMath],
      rehypePlugins: [[rehypeKatex, { strict: "error", throwOnError: true }]],
    }),
  },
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
      customCss: ["katex/dist/katex.min.css", "./src/styles/docs.css"],
      social: [{ icon: "github", label: "Source code on GitHub", href: REPOSITORY }],
      sidebar,
    }),
    docsPolicy(),
  ],
});
