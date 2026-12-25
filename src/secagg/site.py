"""The web site: its pages, its rounds, and a recording of both (design section 12c, DS-27).

The pages ask for a round by a fixed name such as rounds/attack-3.json. The local server answers
with a new round, and the public site with a recorded one, so both run the same pages. The pages
are an Astro project in the directory web, and this module uses what its build has written.
"""

import json
import pathlib
import shutil

from secagg.replay import catalogue, replay
from secagg.scenarios import SCENARIOS
from secagg.trace import VIEW_COHORT

PAGE_DIRECTORY = pathlib.Path(__file__).resolve().parents[2] / "web" / "dist"
INDEX = "rounds/index.json"
_TYPES = {
    ".html": "text/html; charset=utf-8",
    ".css": "text/css; charset=utf-8",
    ".js": "text/javascript; charset=utf-8",
    ".txt": "text/plain; charset=utf-8",
    ".json": "application/json",
    ".xml": "application/xml",
    ".svg": "image/svg+xml",
    ".ico": "image/x-icon",
    ".png": "image/png",
    ".jpg": "image/jpeg",
    ".webp": "image/webp",
    ".woff2": "font/woff2",
    ".woff": "font/woff",
    ".ttf": "font/ttf",
    ".wasm": "application/wasm",
}

# Every round that can be asked for: its name, the scenario and the attacked client. Without an
# attack there is no such client, and one round is enough. The site always shows five clients.
ROUNDS = {
    f"rounds/{name}-{target_id}.json": (name, target_id)
    for name, scenario in SCENARIOS.items()
    for target_id in (VIEW_COHORT.ids if scenario.attack else VIEW_COHORT.ids[:1])
}


def files() -> dict[str, str]:
    """Return the name and the content type of every file of the built pages.

    Raises ValueError if the pages have not been built.
    """
    if not (PAGE_DIRECTORY / "index.html").is_file():
        raise ValueError(
            "the web pages are not built: run 'npm ci' and 'npm run build' in the directory web")
    paths = sorted(path for path in PAGE_DIRECTORY.rglob("*") if path.is_file())
    return {
        path.relative_to(PAGE_DIRECTORY).as_posix():
            _TYPES.get(path.suffix, "application/octet-stream")
        for path in paths
    }


def index(recorded: str | None = None) -> dict:
    """Return the list of the scenarios. recorded is the date of a recording, None if live."""
    return {"recorded": recorded, "scenarios": catalogue()}


def record_site(directory: pathlib.Path, recorded: str) -> None:
    """Run every round once and write the whole site to a new directory.

    Raises ValueError if the pages are not built or a round does not end as the design predicts,
    and leaves no site then.
    """
    names = files()  # before the rounds, which take a minute
    rounds = {name: replay(*wanted) for name, wanted in ROUNDS.items()}
    wrong = [name for name, answer in rounds.items() if not answer["result"]["as_expected"]]
    if wrong:
        raise ValueError(f"not as the design predicts: {', '.join(wrong)}")
    directory.mkdir(parents=True)
    for name in names:
        (directory / name).parent.mkdir(parents=True, exist_ok=True)
        shutil.copyfile(PAGE_DIRECTORY / name, directory / name)
    (directory / "rounds").mkdir()
    for name, answer in {INDEX: index(recorded), **rounds}.items():
        (directory / name).write_text(json.dumps(answer), encoding="utf-8")
