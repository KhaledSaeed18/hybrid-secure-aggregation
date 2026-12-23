"""Record every scenario and write the public web site (design specification, section 12c)."""

import argparse
import datetime
import pathlib
import sys

# Lets the script run from any directory without installing the package.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from secagg.cli import exit_status
from secagg.site import ROUNDS, record_site


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run every scenario once, with keys made in memory, and write a web site of "
        "plain files that shows these recordings. It needs no program behind it."
    )
    parser.add_argument("directory", type=pathlib.Path, help="a directory that does not exist yet")
    return parser.parse_args()


def run(args: argparse.Namespace) -> None:
    """Write the site, or fail before the rounds if the directory is there already."""
    if args.directory.exists():
        raise ValueError(f"{args.directory} already exists")
    record_site(args.directory, datetime.date.today().isoformat())
    print(f"{len(ROUNDS)} rounds recorded in {args.directory}")


def main() -> int:
    args = parse_arguments()
    return exit_status(lambda: run(args))


if __name__ == "__main__":
    sys.exit(main())
