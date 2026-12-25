import { defineConfig } from "astro/config";
import { unified } from "@astrojs/markdown-remark";
import starlight from "@astrojs/starlight";
import rehypeKatex from "rehype-katex";
import remarkMath from "remark-math";
import { docsPolicy } from "./scripts/docs-policy.mjs";
import { tableFrames } from "./scripts/table-frames.mjs";
import { sidebar } from "./src/sidebar.mjs";
import { ADDRESS } from "./src/site.mjs";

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
      rehypePlugins: [[rehypeKatex, { strict: "error", throwOnError: true }], tableFrames],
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
      // The bar, the switch for light and dark and the last line are those of the other pages.
      components: {
        Header: "./src/components/docs/Header.astro",
        ThemeProvider: "./src/components/docs/ThemeProvider.astro",
        MobileMenuFooter: "./src/components/docs/MobileMenuFooter.astro",
        Footer: "./src/components/docs/Footer.astro",
      },
      favicon: "/favicon.svg",
      customCss: ["katex/dist/katex.min.css", "./src/styles/shared.css", "./src/styles/docs.css"],
      sidebar,
    }),
    docsPolicy(),
  ],
});
