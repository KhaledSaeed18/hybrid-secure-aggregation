"""Serve the demonstration page on this computer (design specification, section 12c)."""

import argparse
import pathlib
import sys
import webbrowser

# Lets the script run from any directory without installing the package.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from secagg.cli import exit_status
from secagg.webserver import create_server, page_url


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Show the scenarios on a web page that only this computer can reach. The "
        "rounds run in this process with keys made in memory, so no password is needed."
    )
    parser.add_argument("--port", type=int, default=8000,
                        help="0 picks a free port (default: %(default)s)")
    parser.add_argument("--open", action="store_true", help="also open the page in the browser")
    return parser.parse_args()


def run(args: argparse.Namespace) -> None:
    """Serve the page until Ctrl-C."""
    with create_server(args.port) as server:
        print(f"page: {page_url(server)} (stop with Ctrl-C)", flush=True)
        if args.open:
            webbrowser.open(page_url(server))
        try:
            server.serve_forever()
        except KeyboardInterrupt:
            print()  # the normal way to stop, so it is not an error


def main() -> int:
    args = parse_arguments()
    return exit_status(lambda: run(args))


if __name__ == "__main__":
    sys.exit(main())
