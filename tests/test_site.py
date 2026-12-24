"""site.py, the pages and build_site.py (design section 12c, rules DS-25 to DS-27)."""
import json
import re
import subprocess
import sys
from pathlib import Path
from urllib.parse import parse_qs, urlsplit

import pytest

from secagg import site
from secagg.params import D
from secagg.trace import VIEW_COHORT

CLIENT_IDS = VIEW_COHORT.ids  # the site always shows five clients
from secagg.replay import catalogue
from secagg.scenarios import SCENARIOS
from secagg.site import FILES, INDEX, LICENCES, PAGE_DIRECTORY, ROUNDS, index, record_site
from secagg.webserver import HEADERS
from secagg.wire import MsgType

REPOSITORY = Path(__file__).resolve().parent.parent
PAGES = ("index.html", "simulation.html")
GITHUB = "https://github.com/KhaledSaeed18"
ADDRESS = "https://secagg.khaledsaeed.tech/"
TEXT_FILES = [name for name, kind in FILES.items() if kind.startswith(("text/", "image/svg"))]


def page_file(name):
    return (PAGE_DIRECTORY / name).read_text(encoding="utf-8")


def all_scripts():
    return "\n".join(page_file(name) for name in FILES if name.endswith(".js"))


# --- the rounds and their recording


def test_there_is_a_name_for_every_scenario_and_target():
    expected = {(name, i) for name in SCENARIOS for i in CLIENT_IDS
                if SCENARIOS[name].attack or i == 1}
    assert set(ROUNDS.values()) == expected and len(ROUNDS) == len(expected) == 67
    assert ROUNDS["rounds/attack-3.json"] == ("attack", 3) and INDEX not in ROUNDS


def test_the_index_says_whether_the_rounds_are_recorded():
    assert index() == {"recorded": None, "scenarios": catalogue()}
    assert index("2026-12-23")["recorded"] == "2026-12-23"


@pytest.fixture
def quick_replay(monkeypatch):
    """Replace the rounds. The names in the returned set end differently than predicted."""
    wrong = set()

    def fake(scenario, target_id):
        return {"ran": [scenario, target_id], "result": {"as_expected": scenario not in wrong}}

    monkeypatch.setattr(site, "replay", fake)
    return wrong


def test_the_recording_is_the_whole_site(quick_replay, tmp_path):
    record_site(tmp_path / "new" / "site", "2026-12-23")
    root = tmp_path / "new" / "site"
    files = {str(path.relative_to(root)) for path in root.rglob("*") if path.is_file()}
    assert files == {*FILES, *ROUNDS, INDEX, *LICENCES}
    for name in FILES:
        assert (root / name).read_bytes() == (PAGE_DIRECTORY / name).read_bytes()
    for name, wanted in ROUNDS.items():
        assert json.loads((root / name).read_text())["ran"] == list(wanted)
    assert json.loads((root / INDEX).read_text()) == index("2026-12-23")


def test_a_wrong_round_gives_no_site(quick_replay, tmp_path):
    quick_replay.add("attack-both")
    with pytest.raises(ValueError, match="attack-both-1.json"):
        record_site(tmp_path / "site", "2026-12-23")
    assert list(tmp_path.iterdir()) == []


def test_a_recorded_round_is_a_real_one(monkeypatch, tmp_path):
    name = "rounds/attack-3.json"
    monkeypatch.setattr(site, "ROUNDS", {name: ROUNDS[name]})
    record_site(tmp_path / "site", "2026-12-23")
    answer = json.loads((tmp_path / "site" / name).read_text())
    assert answer["target"] == 3 and answer["result"]["sum_equals_target_update"] is True


def test_the_script_leaves_an_existing_directory_alone(tmp_path):
    (tmp_path / "mine.txt").write_text("mine")
    done = subprocess.run(
        [sys.executable, "-B", str(REPOSITORY / "scripts" / "build_site.py"), str(tmp_path)],
        capture_output=True, text=True, timeout=30,
    )
    assert done.returncode == 1 and done.stderr == f"error: {tmp_path} already exists\n"
    assert [path.name for path in tmp_path.iterdir()] == ["mine.txt"]


# --- the pages


def test_every_file_of_the_pages_is_part_of_the_site():
    names = {path.name for path in PAGE_DIRECTORY.iterdir()}
    assert names == {*FILES, *LICENCES}


def test_the_pages_load_nothing_from_another_origin():
    """A full address stands only in a link to follow and in the data for link previews."""
    for name in TEXT_FILES:
        text = re.sub(r'<a (class="[\w ]+" )?href="https://[^"]+"', "<a", page_file(name))
        text = re.sub(rf'<meta property="og:(url|image)" content="{ADDRESS}[\w.]*">', "", text)
        addresses = re.findall(r"(?:https?:)?//[\w.-]+\.\w+[\w./-]*", text)
        assert set(addresses) <= {"http://www.w3.org/2000/svg"}, name
        assert "@import" not in text
        assert set(re.findall(r"url\(([^)]*)\)", text)) <= {f'"{file}"' for file in FILES}


@pytest.mark.parametrize("page", PAGES)
def test_a_page_carries_the_policy_itself(page):
    """A static host does not send it. A page cannot set frame-ancestors, only a header can."""
    policy = re.search(r'Content-Security-Policy" content="([^"]+)"', page_file(page))[1]
    assert f"{policy}; frame-ancestors 'none'" == HEADERS["Content-Security-Policy"]


@pytest.mark.parametrize("page", PAGES)
def test_a_page_has_no_inline_code(page):
    """The content security policy would block it."""
    text = page_file(page)
    assert len(re.findall(r"<script", text)) == len(re.findall(
        r'<script src="[\w.]+" type="module"></script>', text)) == 1
    assert "<style" not in text and " style=" not in text and not re.search(r"\son\w+=", text)
    assert "innerHTML" not in all_scripts() and "eval(" not in all_scripts()


@pytest.mark.parametrize("page", PAGES)
def test_what_a_page_refers_to_exists(page):
    """All addresses are relative, because the public site may lie in a subdirectory."""
    for address in re.findall(r'(?:href|src)="([^"#]+)', page_file(page)):
        address = address.replace("&amp;", "&")
        if not address.startswith("https://"):
            assert address == "./" or address in FILES
        elif address.startswith(f"{GITHUB}/hybrid-secure-aggregation/blob/main/"):
            assert (REPOSITORY / address.partition("/blob/main/")[2]).is_file()


@pytest.mark.parametrize("page", PAGES)
def test_a_link_to_a_page_has_a_preview(page):
    """Other sites read these lines, and they need the full address of the picture."""
    text = page_file(page)
    own = "" if page == "index.html" else page
    assert f'property="og:url" content="{ADDRESS}{own}"' in text
    picture = re.search(rf'property="og:image" content="{ADDRESS}([\w.]+)"', text)[1]
    assert FILES[picture] == "image/jpeg"


@pytest.mark.parametrize("page", PAGES)
def test_the_logo_has_five_bars_and_its_masks_cancel(page):
    logo = re.search(r'<a class="logo".*?</a>', page_file(page), re.DOTALL)[0]
    assert len(re.findall(r'<path d="', logo)) == len(CLIENT_IDS)
    masks = re.findall(r"\.logo:hover path:nth-child\((\d)\) .*?\((-?\d+)px\)",
                       page_file("style.css"))
    assert [int(bar) for bar, _ in masks] == list(CLIENT_IDS)
    assert sum(int(mask) for _, mask in masks) == 0


@pytest.mark.parametrize("page", PAGES)
def test_the_drawing_does_not_hide_its_buttons(page):
    """role="img" would tell a screen reader that there is nothing to use inside."""
    assert re.search(r'<svg id="stage"[^>]* role="(\w+)"', page_file(page))[1] == "group"


def test_the_masks_of_a_client_need_no_mouse():
    stage = page_file("stage.js")
    for needed in ('role: "button"', "tabindex: 0", '"aria-label"', '"aria-pressed"',
                   'addEventListener("click"', 'addEventListener("keydown"'):
        assert needed in stage
    assert "#stage .client:focus-visible .ring" in page_file("style.css")
    # The space bar on a client must not also start the round.
    assert 'matches("button, [role=button]")' in page_file("simulation.js")


def test_the_drawing_has_a_layout_for_every_screen():
    drawing = page_file("stage.js")
    layouts = re.findall(r"^  (\w+): \{\n    width: (\d+), height: (\d+)", drawing, re.M)
    assert [name for name, _, _ in layouts] == ["wide", "medium", "tall"]
    # Before a script runs, the first page keeps room for the drawing in the right shape, and it
    # changes the shape at the same width as the script.
    style = page_file("home.css")
    sizes = {name: f"aspect-ratio: {width} / {height}" for name, width, height in layouts}
    phone = re.search(r'PHONE = matchMedia\("(.+?)"\)', drawing)[1]
    assert sizes["wide"] in style
    assert f"@media {phone} {{ #stage {{ {sizes['tall']}; }} }}" in style


def test_every_link_into_the_repository_leads_to_a_file():
    text = "".join(page_file(page) for page in PAGES)
    files = re.findall(rf'href="{GITHUB}/hybrid-secure-aggregation/blob/main/([^"#]+)"', text)
    forms = re.findall(r'/issues/new\?template=([^"&]+)"', text)
    assert files and forms
    for name in (*files, *(f".github/ISSUE_TEMPLATE/{form}" for form in forms)):
        assert (REPOSITORY / name).is_file(), name


def test_every_link_to_a_round_leads_to_one():
    links = re.findall(r'href="simulation\.html(#[^"]+)"', page_file("index.html"))
    for link in links:
        wanted = parse_qs(urlsplit(link.replace("&amp;", "&")).fragment)
        name = f"rounds/{wanted['scenario'][0]}-{wanted['target'][0]}.json"
        assert name in ROUNDS
    shown = re.findall(r'data-round="([\w-]+)"', page_file("index.html"))
    assert len(links) == 7 and shown == ["attack", "attack-defence-a", "attack-defence-b"]


def test_the_numbers_on_the_first_page():
    text = page_file("index.html")
    assert f"{D:,} numbers" in text and f"All {len(SCENARIOS)} scenarios" in text


@pytest.mark.parametrize("page, script", [("index.html", "home.js"),
                                          ("simulation.html", "simulation.js")])
def test_every_element_that_a_script_asks_for_exists(page, script):
    ids = re.findall(r'\bid="([\w-]+)"', page_file(page))
    wanted = set(re.findall(r'\$\("([\w-]+)"\)', page_file(script) + page_file("stage.js")))
    assert len(ids) == len(set(ids)) and wanted <= set(ids)


@pytest.mark.parametrize("page, script", [("index.html", "home.js"),
                                          ("simulation.html", "simulation.js")])
def test_a_page_loads_its_modules_early(page, script):
    """Otherwise the browser learns of them only when it has read the script."""
    early = re.findall(r'<link rel="modulepreload" href="([^"]+)">', page_file(page))
    assert early == re.findall(r'from "\./([^"]+)";', page_file(script))


def test_the_scripts_import_only_files_of_the_site():
    imports = re.findall(r'^import .* from "\./([^"]+)";$', all_scripts(), re.MULTILINE)
    assert imports and set(imports) <= set(FILES)
    assert len(imports) == len(re.findall(r"^\s*import\b|\bimport\(", all_scripts(), re.MULTILINE))


def test_the_icons_are_exactly_those_that_the_site_uses():
    icons = re.findall(r'<symbol id="icon-([\w-]+)"', page_file("icons.svg"))
    pages = "".join(page_file(page) for page in PAGES)
    used = set(re.findall(r'href="#icon-([\w-]+)"', pages))
    words = set(re.findall(r'"([\w-]+)"', all_scripts()))
    assert len(icons) == len(set(icons)) and used <= set(icons)
    assert set(icons) <= used | words
    named = set(re.findall(r'icon(?:Name)?: "([\w-]+)"', all_scripts()))
    assert named and named <= set(icons)


def test_every_message_has_an_icon():
    table = re.search(r"MESSAGE_ICONS = \{(.*?)\};", page_file("stage.js"), re.DOTALL)[1]
    chosen = dict(re.findall(r'(\w+): "([\w-]+)"', table))
    assert set(chosen) == {kind.name for kind in MsgType} - {"HELLO"}  # sent before the round
    assert all(f'id="icon-{name}"' in page_file("icons.svg") for name in chosen.values())
