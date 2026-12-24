"""The web site: its pages, its rounds, and a recording of both (design section 12c, DS-27).

The pages ask for a round by a fixed name such as rounds/attack-3.json. The local server answers
with a new round, and the public site with a recorded one, so both run the same pages.
"""

import json
import pathlib
import shutil

from secagg.replay import catalogue, replay
from secagg.scenarios import SCENARIOS
from secagg.trace import VIEW_COHORT

PAGE_DIRECTORY = pathlib.Path(__file__).resolve().parent / "page"
LICENCES = ("icons-license.txt", "familjen-grotesk-license.txt")
_TEXT = {".html": "text/html", ".css": "text/css", ".js": "text/javascript"}
INDEX = "rounds/index.json"

# The only files there are, with their types.
FILES = {name: f"{_TEXT[pathlib.Path(name).suffix]}; charset=utf-8" for name in (
    "index.html", "home.css", "home.js",
    "simulation.html", "simulation.css", "simulation.js",
    "style.css", "dom.js", "round.js", "rounds.js", "stage.js",
)} | {
    "icons.svg": "image/svg+xml",
    "favicon.svg": "image/svg+xml",
    "favicon.ico": "image/x-icon",
    "apple-touch-icon.png": "image/png",
    "familjen-grotesk.woff2": "font/woff2",
    "sum.webp": "image/webp",
    "masked.webp": "image/webp",
    "social.jpg": "image/jpeg",  # for the previews of other sites that link here
}

# Every round that can be asked for: its name, the scenario and the attacked client. Without an
# attack there is no such client, and one round is enough. The site always shows five clients.
ROUNDS = {
    f"rounds/{name}-{target_id}.json": (name, target_id)
    for name, scenario in SCENARIOS.items()
    for target_id in (VIEW_COHORT.ids if scenario.attack else VIEW_COHORT.ids[:1])
}


def index(recorded: str | None = None) -> dict:
    """Return the list of the scenarios. recorded is the date of a recording, None if live."""
    return {"recorded": recorded, "scenarios": catalogue()}


def record_site(directory: pathlib.Path, recorded: str) -> None:
    """Run every round once and write the whole site to a new directory.

    Raises ValueError if a round does not end as the design predicts, and leaves no site then.
    """
    rounds = {name: replay(*wanted) for name, wanted in ROUNDS.items()}
    wrong = [name for name, answer in rounds.items() if not answer["result"]["as_expected"]]
    if wrong:
        raise ValueError(f"not as the design predicts: {', '.join(wrong)}")
    directory.mkdir(parents=True)
    for name in (*FILES, *LICENCES):
        shutil.copyfile(PAGE_DIRECTORY / name, directory / name)
    (directory / "rounds").mkdir()
    for name, answer in {INDEX: index(recorded), **rounds}.items():
        (directory / name).write_text(json.dumps(answer), encoding="utf-8")
