// Turns the documents of ../docs into pages of the documentation. Those files stay the only
// source: the copies are made for every build and are not in the repository.
import { mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { REPOSITORY } from "../src/site.mjs";

const SOURCE = new URL("../../docs/", import.meta.url);
const TARGET = new URL("../src/content/docs/docs/reference/", import.meta.url);

const DOCUMENTS = {
  "design-spec": "Every message, byte format, parameter and rule of the protocol, with the reasons.",
  security: "What is protected, what is not, and the tests that hold each property.",
  interfaces: "The functions, arguments and errors of every module.",
};

// A link between these documents becomes a link between pages, any other one leads to GitHub.
function link(address) {
  if (/^(#|https?:|mailto:)/.test(address)) return address;
  const [file, part] = address.split("#");
  const name = file.replace(/\.md$/, "");
  if (name in DOCUMENTS) return `/docs/reference/${name}.html${part ? `#${part}` : ""}`;
  return new URL(address, `${REPOSITORY}/blob/main/docs/`).href;
}

mkdirSync(TARGET, { recursive: true });
for (const [name, description] of Object.entries(DOCUMENTS)) {
  const text = readFileSync(new URL(`${name}.md`, SOURCE), "utf-8");
  const [, title, body] = text.match(/^# (.+)\n([^]*)$/);
  const head = {
    title,
    description,
    editUrl: `${REPOSITORY}/blob/main/docs/${name}.md`,
  };
  const lines = Object.entries(head).map(([key, value]) => `${key}: ${JSON.stringify(value)}`);
  const page = body.replace(/\]\(([^)\s]+)\)/g, (_, address) => `](${link(address)})`);
  writeFileSync(new URL(`${name}.md`, TARGET), `---\n${lines.join("\n")}\n---\n${page}`);
}
