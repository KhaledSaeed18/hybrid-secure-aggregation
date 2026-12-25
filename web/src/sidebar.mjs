// The order of the documentation. Every page under src/content/docs/docs/ has its place here, and
// the links to the previous and the next page follow it.
const group = (label, folder, names, collapsed = true) => ({
  label,
  collapsed,
  items: names.map((name) => `docs/${folder}/${name}`),
});

export const sidebar = [
  { label: "Overview", slug: "docs" },
  "docs/start/five-minutes",
  group("Foundations", "foundations", [
    "federated-learning", "neural-network", "updates-leak", "secure-aggregation",
    "model-inconsistency",
  ], false),
  group("Cryptography", "crypto", [
    "overview", "modular-arithmetic", "diffie-hellman", "rsa-pss", "sha-256", "hkdf", "aes-ctr",
    "key-files", "shamir", "share-channel", "parameters", "keys",
  ]),
  group("The protocol", "protocol", [
    "threat-model", "architecture", "round", "by-hand", "messages", "round-message", "encoding",
    "masking", "rules", "clients",
  ]),
  group("Attack and defences", "attack", [
    "suppression", "variants", "defence-a", "defence-b", "same-model",
  ]),
  group("Extensions", "extensions", ["evidence", "recovery", "recovery-limit", "training"]),
  group("Implementation", "implementation", [
    "technologies", "structure", "critical-code", "scripts", "web-site",
  ]),
  group("Tests and results", "testing", [
    "method", "suite", "scenarios", "clients", "hostile", "defects", "performance", "gaps",
  ]),
  group("Security", "security", ["objectives", "arguments", "limits"]),
  group("Guides", "guides", ["install", "scenarios", "by-hand", "simulation", "troubleshooting"]),
  group("Project", "project", ["status", "lessons", "future", "glossary", "references", "credits"]),
  group("Reference", "reference", ["design-spec", "security", "interfaces"]),
  // Not a page of the documentation: docs.css sets it apart and gives it an arrow.
  { label: "Simulation page", link: "/simulation.html", attrs: { "data-leaves-docs": "" } },
];
