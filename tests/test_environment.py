"""Checks that the installed libraries are the pinned ones (design specification, DS-2)."""
from importlib.metadata import version
from pathlib import Path

REQUIREMENTS = Path(__file__).resolve().parent.parent / "requirements.txt"


def pinned_versions():
    pins = {}
    for line in REQUIREMENTS.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            name, wanted = line.split("==")
            pins[name] = wanted
    return pins


def test_every_requirement_is_pinned_to_an_exact_version():
    for line in REQUIREMENTS.read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            assert "==" in line, f"not pinned: {line}"


def test_installed_versions_match_the_pins():
    for name, wanted in pinned_versions().items():
        assert version(name) == wanted, f"{name}: installed {version(name)}, pinned {wanted}"


def test_package_imports():
    import secagg  # noqa: F401
