"""site.py, the pages and build_site.py (design section 12c, rules DS-25 to DS-27).

The tests of the finished pages need a build (npm run build in the directory web). Without one
they are skipped. The workflow that publishes the site always builds first.
"""
import base64
import hashlib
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
from secagg.site import INDEX, PAGE_DIRECTORY, ROUNDS, files, index, record_site
from secagg.webserver import POLICY
from secagg.wire import MsgType

REPOSITORY = Path(__file__).resolve().parent.parent
WEB = REPOSITORY / "web"
PAGES = ("index.html", "simulation.html")
DOCS = ("docs.html", "docs/reference/design-spec.html", "docs/reference/interfaces.html",
        "docs/reference/security.html")
THEME_SCRIPT = '<script src="/theme.js"></script>'
GITHUB = "https://github.com/KhaledSaeed18"
ADDRESS = "https://secagg.khaledsaeed.tech/"
SCRIPTS = sorted(path.name for path in (WEB / "src/scripts").iterdir())
STYLES = ("shared.css", "style.css", "home.css", "simulation.css")

needs_build = pytest.mark.skipif(not (PAGE_DIRECTORY / "index.html").is_file(),
                                 reason="the web pages are not built")


def script(name):
    return (WEB / "src/scripts" / name).read_text(encoding="utf-8")


def style(name):
    return (WEB / "src/styles" / name).read_text(encoding="utf-8")


def public(name):
    return (WEB / "public" / name).read_text(encoding="utf-8")


def built(name):
    return (PAGE_DIRECTORY / name).read_text(encoding="utf-8")


def documentation():
    """Every page of the documentation, by its address."""
    return ["docs.html", *sorted(name for name in files()
                                 if name.startswith("docs/") and name.endswith(".html"))]


def all_scripts():
    return "\n".join(script(name) for name in SCRIPTS)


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


@pytest.fixture
def small_build(monkeypatch, tmp_path_factory):
    """Replace the built pages by two files, so that these tests need no Node.js."""
    directory = tmp_path_factory.mktemp("dist")
    (directory / "docs").mkdir()
    for name in ("index.html", "docs/page.html"):
        (directory / name).write_text(name)
    monkeypatch.setattr(site, "PAGE_DIRECTORY", directory)


def test_the_recording_is_the_whole_site(quick_replay, small_build, tmp_path):
    record_site(tmp_path / "new" / "site", "2026-12-23")
    root = tmp_path / "new" / "site"
    written = {path.relative_to(root).as_posix() for path in root.rglob("*") if path.is_file()}
    assert written == {"index.html", "docs/page.html", *ROUNDS, INDEX}
    for name in files():
        assert (root / name).read_text() == name
    for name, wanted in ROUNDS.items():
        assert json.loads((root / name).read_text())["ran"] == list(wanted)
    assert json.loads((root / INDEX).read_text()) == index("2026-12-23")


def test_a_wrong_round_gives_no_site(quick_replay, small_build, tmp_path):
    quick_replay.add("attack-both")
    with pytest.raises(ValueError, match="attack-both-1.json"):
        record_site(tmp_path / "site", "2026-12-23")
    assert list(tmp_path.iterdir()) == []


def test_without_a_build_no_round_runs(monkeypatch, tmp_path):
    monkeypatch.setattr(site, "PAGE_DIRECTORY", tmp_path / "none")
    monkeypatch.setattr(site, "replay", lambda *wanted: pytest.fail("a round has run"))
    with pytest.raises(ValueError, match="npm run build"):
        record_site(tmp_path / "site", "2026-12-23")
    assert list(tmp_path.iterdir()) == []


def test_a_recorded_round_is_a_real_one(monkeypatch, small_build, tmp_path):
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


@needs_build
def test_the_addresses_of_the_pages_stay():
    names = files()
    assert {*PAGES, *DOCS, "404.html", "social.jpg", "icons-license.txt",
            "familjen-grotesk-license.txt", "katex-license.txt"} <= set(names)
    assert not any(name.startswith("rounds/") for name in names)
    assert "application/octet-stream" not in {
        kind for name, kind in names.items() if not name.startswith("pagefind/")}


def test_the_sources_load_nothing_from_another_origin():
    for text in (*map(script, SCRIPTS), *map(style, (*STYLES, "docs.css")), public("icons.svg"),
                 public("theme.js")):
        addresses = re.findall(r"(?:https?:)?//[\w.-]+\.\w+[\w./-]*", text)
        assert set(addresses) <= {"http://www.w3.org/2000/svg"}
        assert "@import" not in text
        for file in re.findall(r"url\(([^)]*)\)", text):
            assert (WEB / "public" / file.strip('"/')).is_file()


@needs_build
@pytest.mark.parametrize("page", (*PAGES, *DOCS, "404.html"))
def test_a_page_loads_nothing_from_another_origin(page):
    """A full address stands only in a link to follow and in the data about the page."""
    text = built(page)
    loaded = re.findall(r'<(?:script|img|iframe|source)\b[^>]*\ssrc="([^"]+)"', text)
    loaded += re.findall(
        r'<link(?=[^>]*rel="(?:stylesheet|preload|modulepreload|icon)")[^>]*href="([^"]+)"', text)
    assert loaded and not [address for address in loaded if re.match(r"\w+:|//", address)]
    for address in loaded:
        assert address.removeprefix("/") in files()


@needs_build
@pytest.mark.parametrize("page", PAGES)
def test_a_page_carries_the_policy_itself(page):
    """A static host does not send it. A page cannot set frame-ancestors, only a header can."""
    policy = re.search(r'Content-Security-Policy" content="([^"]+)"', built(page))[1]
    assert f"{policy}; frame-ancestors 'none'" == POLICY


@needs_build
@pytest.mark.parametrize("page", (*DOCS, "404.html"))
def test_a_page_of_the_documentation_allows_only_its_own_scripts(page):
    text = built(page)
    [policy] = re.findall(r'Content-Security-Policy" content="([^"]+)"', text)
    code = re.findall(r"<script(?![^>]*\ssrc=)[^>]*>(.*?)</script>", text, re.DOTALL)
    hashes = {base64.b64encode(hashlib.sha256(part.encode()).digest()).decode() for part in code}
    assert set(re.findall(r"'sha256-([^']+)'", policy)) == hashes and hashes
    assert policy.startswith("default-src 'none'; script-src 'self' 'wasm-unsafe-eval' 'sha256-")
    assert "'unsafe-inline'" not in policy.partition("; style-src")[0]
    assert "http" not in policy and "*" not in policy
    # The policy counts from where it stands, so it must come before the first script.
    assert text.index("Content-Security-Policy") < text.index("<script")


@needs_build
@pytest.mark.parametrize("page", PAGES)
def test_a_page_has_no_inline_code(page):
    """The content security policy would block it."""
    text = built(page)
    # The first script sets the theme before anything is drawn, the other one is the page's own.
    assert len(re.findall(r"<script", text)) == 2
    assert text.index(THEME_SCRIPT) < text.index("</head>")
    assert len(re.findall(r'<script type="module" src="/_astro/[^"]+"></script>', text)) == 1
    assert "<style" not in text and " style=" not in text and not re.search(r"\son\w+=", text)
    assert "innerHTML" not in all_scripts() and "eval(" not in all_scripts()


@needs_build
@pytest.mark.parametrize("page", (*PAGES, *DOCS))
def test_what_a_page_refers_to_exists(page):
    for address in re.findall(r'(?:href|src)="([^"]+)"', built(page)):
        address, _, part = address.replace("&amp;", "&").partition("#")
        if address.startswith(f"{GITHUB}/hybrid-secure-aggregation/blob/main/"):
            assert (REPOSITORY / address.partition("/blob/main/")[2]).is_file()
        elif address and not address.startswith("https://"):
            name = address.removeprefix("./").removeprefix("/") or "index.html"
            assert name in files(), address
            if part and name in documentation():
                assert f'id="{part}"' in built(name), f"{address}#{part}"


@needs_build
def test_every_page_of_the_documentation_passes_the_same_checks():
    """The tests above name four pages. The others are checked here, in one test."""
    others = set(documentation()) - set(DOCS)
    assert len(others) == len(list((WEB / "src/content/docs/docs").rglob("*.md"))) - len(DOCS)
    for page in sorted(others):
        test_a_page_loads_nothing_from_another_origin(page)
        test_a_page_of_the_documentation_allows_only_its_own_scripts(page)
        test_what_a_page_refers_to_exists(page)


@needs_build
def test_the_documentation_leaves_nothing_out():
    """Every page has a place in the sidebar, and every figure stands on a page with a text."""
    pages = {page: built(page) for page in documentation()}
    sidebar = re.search(r'<nav class="sidebar.*?</nav>', pages["docs.html"], re.DOTALL)[0]
    assert set(re.findall(r'href="/(docs[^"#]*)"', sidebar)) == set(pages)
    pictures = re.findall(r'<img src="/(figures/[^"]+)"[^>]* alt="([^"]*)"', "".join(pages.values()))
    pictures += [(name, alt) for alt, name in re.findall(
        r'<img alt="([^"]*)" src="/(figures/[^"]+)"', "".join(pages.values()))]
    assert {name for name, _ in pictures} == {name for name in files()
                                              if name.startswith("figures/")}
    assert all(alt for _, alt in pictures)


@needs_build
def test_the_documents_of_the_repository_are_pages():
    """web/scripts/sync-docs.mjs copies them for every build."""
    for name in ("design-spec", "security", "interfaces"):
        title = (REPOSITORY / f"docs/{name}.md").read_text().partition("\n")[0].removeprefix("# ")
        page = built(f"docs/reference/{name}.html")
        assert re.search(rf"<h1[^>]*>\s*{re.escape(title)}\s*</h1>", page)


@needs_build
@pytest.mark.parametrize("page", PAGES)
def test_a_link_to_a_page_has_a_preview(page):
    """Other sites read these lines, and they need the full address of the picture."""
    text = built(page)
    own = "" if page == "index.html" else page
    assert f'property="og:url" content="{ADDRESS}{own}"' in text
    picture = re.search(rf'property="og:image" content="{ADDRESS}([\w.]+)"', text)[1]
    assert files()[picture] == "image/jpeg"


@needs_build
@pytest.mark.parametrize("page", PAGES)
def test_the_logo_has_five_bars_and_its_masks_cancel(page):
    logo = re.search(r'<a class="logo".*?</a>', built(page), re.DOTALL)[0]
    assert len(re.findall(r'<path d="', logo)) == len(CLIENT_IDS)
    masks = re.findall(r"\.logo:hover path:nth-child\((\d)\) .*?\((-?\d+)px\)",
                       style("shared.css"))
    assert [int(bar) for bar, _ in masks] == list(CLIENT_IDS)
    assert sum(int(mask) for _, mask in masks) == 0


@needs_build
@pytest.mark.parametrize("page", (*PAGES, *DOCS, "404.html"))
def test_every_page_has_the_same_bar_and_one_switch_for_the_theme(page):
    text = built(page)
    assert THEME_SCRIPT in text and "<starlight-theme-select" not in text
    [switch] = re.findall(r'<button[^>]* id="theme"[^>]*>', text)
    assert 'role="switch"' in switch and 'aria-label="Dark mode"' in switch
    bar = re.search(r'<nav class="bar".*?</nav>', text, re.DOTALL)[0]
    assert switch in bar
    assert [address for address in re.findall(r'<a [^>]*href="([^"]+)"', bar)
            if address.startswith("/")] == ["/", "/simulation.html", "/docs.html"]


def test_the_dark_theme_is_neutral_and_easy_to_read():
    """No green ground, and 5.5 to 1 or more between the words and every ground, in both themes."""
    shared = style("shared.css")
    light, dark = (dict(re.findall(r"--([\w-]+): (#[0-9a-f]{6});", block)) for block in (
        re.search(r"^:root \{(.*?)^\}", shared, re.M | re.S)[1],
        re.search(r'^:root\[data-theme="dark"\] \{(.*?)^\}', shared, re.M | re.S)[1]))
    grounds = ("paper", "hover", "chosen", "client-side", "server-side")

    def channels(colour):
        return [int(colour[i:i + 2], 16) for i in (1, 3, 5)]

    def luminance(colour):
        parts = [c / 255 / 12.92 if c <= 10 else ((c / 255 + 0.055) / 1.055) ** 2.4
                 for c in channels(colour)]
        return 0.2126 * parts[0] + 0.7152 * parts[1] + 0.0722 * parts[2]

    def contrast(one, two):
        low, high = sorted((luminance(one), luminance(two)))
        return (high + 0.05) / (low + 0.05)

    for ground in (*grounds, "night"):
        assert max(channels(dark[ground])) - min(channels(dark[ground])) <= 5, ground
        assert luminance(dark[ground]) < 0.03
    for theme in (light, {**light, **dark}):
        for ground in grounds:
            for words in ("ink", "text", "good-strong"):
                assert contrast(theme[words], theme[ground]) >= 5.5, (words, ground)
        for words in ("quiet", "good", "bad"):
            assert contrast(theme[words], theme["paper"]) >= 5.5, words
        for fill in ("fill", "fill-hover"):
            assert contrast(theme["on-fill"], theme[fill]) >= 5.5


@needs_build
@pytest.mark.parametrize("page", PAGES)
def test_the_drawing_does_not_hide_its_buttons(page):
    """role="img" would tell a screen reader that there is nothing to use inside."""
    assert re.search(r'<svg id="stage"[^>]* role="(\w+)"', built(page))[1] == "group"


def test_the_masks_of_a_client_need_no_mouse():
    stage = script("stage.js")
    for needed in ('role: "button"', "tabindex: 0", '"aria-label"', '"aria-pressed"',
                   'addEventListener("click"', 'addEventListener("keydown"'):
        assert needed in stage
    assert "#stage .client:focus-visible .ring" in style("style.css")
    # The space bar on a client must not also start the round.
    assert 'matches("button, [role=button]")' in script("simulation.js")


def test_the_drawing_has_a_layout_for_every_screen():
    drawing = script("stage.js")
    layouts = re.findall(r"^  (\w+): \{\n    width: (\d+), height: (\d+)", drawing, re.M)
    assert [name for name, _, _ in layouts] == ["wide", "medium", "tall"]
    # Before a script runs, the first page keeps room for the drawing in the right shape, and it
    # changes the shape at the same width as the script.
    home = style("home.css")
    sizes = {name: f"aspect-ratio: {width} / {height}" for name, width, height in layouts}
    phone = re.search(r'PHONE = matchMedia\("(.+?)"\)', drawing)[1]
    assert sizes["wide"] in home
    assert f"@media {phone} {{ #stage {{ {sizes['tall']}; }} }}" in home


@needs_build
def test_every_link_into_the_repository_leads_to_a_file():
    text = "".join(built(page) for page in PAGES)
    files = re.findall(rf'href="{GITHUB}/hybrid-secure-aggregation/blob/main/([^"#]+)"', text)
    forms = re.findall(r'/issues/new\?template=([^"&]+)"', text)
    assert files and forms
    for name in (*files, *(f".github/ISSUE_TEMPLATE/{form}" for form in forms)):
        assert (REPOSITORY / name).is_file(), name


@needs_build
def test_every_link_to_a_round_leads_to_one():
    links = re.findall(r'href="simulation\.html(#[^"]+)"', built("index.html"))
    for link in links:
        wanted = parse_qs(urlsplit(link.replace("&amp;", "&")).fragment)
        name = f"rounds/{wanted['scenario'][0]}-{wanted['target'][0]}.json"
        assert name in ROUNDS
    shown = re.findall(r'data-round="([\w-]+)"', built("index.html"))
    assert len(links) == 7 and shown == ["attack", "attack-defence-a", "attack-defence-b"]


@needs_build
def test_the_numbers_on_the_first_page():
    text = built("index.html")
    assert f"{D:,} numbers" in text and f"All {len(SCENARIOS)} scenarios" in text


@needs_build
@pytest.mark.parametrize("page, name", [("index.html", "home.js"),
                                        ("simulation.html", "simulation.js")])
def test_every_element_that_a_script_asks_for_exists(page, name):
    ids = re.findall(r'\bid="([\w-]+)"', built(page))
    wanted = set(re.findall(r'\$\("([\w-]+)"\)', script(name) + script("stage.js")))
    assert len(ids) == len(set(ids)) and wanted <= set(ids)


def test_the_scripts_import_only_files_of_the_site():
    imports = re.findall(r'^import .* from "\./([^"]+)";$', all_scripts(), re.MULTILINE)
    assert imports and set(imports) <= set(SCRIPTS)
    assert len(imports) == len(re.findall(r"^\s*import\b|\bimport\(", all_scripts(), re.MULTILINE))


@needs_build
def test_the_icons_are_exactly_those_that_the_site_uses():
    icons = re.findall(r'<symbol id="icon-([\w-]+)"', public("icons.svg"))
    pages = "".join(built(page) for page in PAGES)
    used = set(re.findall(r'href="#icon-([\w-]+)"', pages))
    # The bar has its icons drawn in during the build, by Icon.astro.
    used |= set(re.findall(r'<Icon name="([\w-]+)"', "".join(
        path.read_text(encoding="utf-8") for path in (WEB / "src").rglob("*.astro"))))
    words = set(re.findall(r'"([\w-]+)"', all_scripts()))
    assert len(icons) == len(set(icons)) and used <= set(icons)
    assert set(icons) <= used | words
    named = set(re.findall(r'icon(?:Name)?: "([\w-]+)"', all_scripts()))
    assert named and named <= set(icons)


def test_every_message_has_an_icon():
    table = re.search(r"MESSAGE_ICONS = \{(.*?)\};", script("stage.js"), re.DOTALL)[1]
    chosen = dict(re.findall(r'(\w+): "([\w-]+)"', table))
    assert set(chosen) == {kind.name for kind in MsgType} - {"HELLO"}  # sent before the round
    assert all(f'id="icon-{name}"' in public("icons.svg") for name in chosen.values())
