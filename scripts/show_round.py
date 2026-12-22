"""Show the messages of one round as a table and, if wanted, as an SVG picture."""

import argparse
import pathlib
import sys

# Lets the script run from any directory without installing the package.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from secagg.demo import SCENARIOS
from secagg.trace import format_steps, steps_to_svg, traced_round


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run one round in this process and show its messages. The keys are made "
        "in memory, so no key file and no password is needed."
    )
    # No "choices" here: traced_round checks both values, and a wrong one gives status 1.
    parser.add_argument("--scenario", default="honest", metavar="NAME",
                        help="one of: " + ", ".join(SCENARIOS) + " (default: %(default)s)")
    parser.add_argument("--target", type=int, default=1, metavar="N",
                        help="the client that the attacks aim at, 1 to 5 (default: %(default)s)")
    parser.add_argument("--svg", type=pathlib.Path, metavar="FILE",
                        help="also write the picture to this file")
    return parser.parse_args()


def run(args: argparse.Namespace) -> None:
    """Run the round, print its steps and write the picture."""
    outcome, steps = traced_round(args.scenario, target_id=args.target)
    print(format_steps(steps))
    ending = "completed" if outcome.completed else "aborted"
    print(f"outcome: {ending}, masked updates received: {len(outcome.uploads)}")
    if args.svg is not None:
        title = SCENARIOS[args.scenario].title
        args.svg.write_text(steps_to_svg(steps, title), encoding="utf-8")


def main() -> int:
    args = parse_arguments()
    try:
        run(args)
        return 0
    except (OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
