// Gives every page of the documentation its content security policy. Starlight writes a few small
// scripts into its pages, so the policy names the hash of each one and allows no other.
import { createHash } from "node:crypto";
import { globSync, readFileSync, writeFileSync } from "node:fs";
import { fileURLToPath } from "node:url";

const INLINE = /<script(?![^>]*\ssrc=)[^>]*>([^]*?)<\/script>/g;

function policy(page) {
  const hashes = [...page.matchAll(INLINE)].map(
    ([, code]) => `'sha256-${createHash("sha256").update(code).digest("base64")}'`);
  return [
    "default-src 'none'",
    // The search of the documentation runs as WebAssembly, in this browser.
    ["script-src 'self' 'wasm-unsafe-eval'", ...new Set(hashes)].join(" "),
    "style-src 'self' 'unsafe-inline'",
    "worker-src 'self'",
    "connect-src 'self'",
    "img-src 'self' data:",
    "font-src 'self'",
    "base-uri 'none'",
    "form-action 'none'",
  ].join("; ");
}

export function docsPolicy() {
  return {
    name: "docs-policy",
    hooks: {
      "astro:build:done": ({ dir }) => {
        const root = fileURLToPath(dir);
        for (const name of globSync("**/*.html", { cwd: root })) {
          const page = readFileSync(root + name, "utf-8");
          if (page.includes('http-equiv="Content-Security-Policy"')) continue;  // has its own
          const [charset] = page.match(/<meta charset="utf-8"\s*\/?>/);
          const meta = `<meta http-equiv="Content-Security-Policy" content="${policy(page)}">`;
          writeFileSync(root + name, page.replace(charset, () => charset + meta));
        }
      },
    },
  };
}
