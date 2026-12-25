# Contributing

Corrections, tests, clearer explanations and reports of mistakes are welcome. Everyone who takes part follows the [code of conduct](CODE_OF_CONDUCT.md).

## Before you start

- **A mistake or a question:** open an [issue](https://github.com/KhaledSaeed18/hybrid-secure-aggregation/issues/new/choose).
- **A weakness in the protocol or the code:** follow the [security policy](SECURITY.md). Do not publish the details first.
- **A small fix:** send a pull request directly.
- **A new feature, or any change to the cryptography:** open an issue first, so that we agree on the design before you write code.

## Set up

```bash
python3 -m venv .venv
.venv/bin/pip install -r requirements.txt
```

```bash
.venv/bin/python -m pytest
```

The web site is built with Python 3.15, so that is the version to use if you have a choice. The versions in `requirements.txt` are pinned on purpose; please do not raise them as part of another change.

The web pages are an [Astro](https://astro.build) project in `web/` and need Node.js 22.23.4 or later. Build them once, or the tests of the finished pages are skipped:

```bash
npm --prefix web ci
```

```bash
npm --prefix web run build
```

To see every change to a page at once, start the program, which answers with the rounds, and in a second terminal the development server:

```bash
.venv/bin/python scripts/run_web.py
```

```bash
npm --prefix web run dev
```

`run_web.py` alone shows the last build. Restart it after a new one.

The documentation is in `web/src/content/docs/docs/`, one Markdown file for each page. A new page also needs its place in `web/src/sidebar.mjs`. Formulas are written in LaTeX between `$` signs, and a mistake in one stops the build. Figures are in `web/public/figures/` and need a text alternative. Links between pages have the form `/docs/folder/page.html#heading`; the tests check that every link, heading and figure exists. The reference pages are copies of the files in `docs/`: change those, not the copies. If you change what the program does, change the pages that describe it as well.

## Rules for the code

- **The design comes first.** [docs/design-spec.md](docs/design-spec.md) fixes every byte layout and parameter. A change to the protocol changes that document in the same pull request, with the reason.
- **Standard primitives only.** Use the `cryptography` library for ciphers, signatures and key exchange. Give a reason, with a source, for every algorithm, mode and key size.
- **No claim beyond the evidence.** The defences mitigate model inconsistency and nothing more. [docs/security.md](docs/security.md) says what is protected and what is not.
- **Every change has a test.** A fix comes with a test that fails without it. A new check on incoming data comes with a test that sends bad data.
- **No secrets.** Never commit a key, a key file, a password or an evidence record of a real run.
- **No new dependency** without an issue first. The web pages load nothing from other sites.
- **The pages stay accessible.** See [ACCESSIBILITY.md](ACCESSIBILITY.md).

## Keep the documents in step

A pull request updates everything that its change makes out of date:

| If you change | Also check |
|---|---|
| The protocol, a parameter or a message | `docs/design-spec.md`, `docs/security.md`, the figures in `docs/figures/` |
| A module's functions | `docs/interfaces.md` |
| A script, an option or a scenario | `README.md`, the web pages |
| The set-up, the tests or a rule | `README.md` (also the badges), this file |
| The web pages (`web/`) | `ACCESSIBILITY.md`, the picture in `docs/figures/` |
| What is or is not protected | `docs/security.md`, `SECURITY.md`, `README.md` |

## Pull requests

- One feature or one fix per pull request, with its tests and documents.
- Write the title as an instruction that says what changes: "Reject a round message with a repeated client".
- Run the full test suite before you send it. The automatic check on `main` covers only the web site.

Your contribution is published under the [MIT licence](LICENSE) of the project.
