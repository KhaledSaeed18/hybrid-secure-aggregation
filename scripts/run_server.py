"""Run the server process: honest, or malicious with --attack (design sections 6 and 10)."""

import argparse
import pathlib
import sys

# Lets the script run from any directory without installing the package.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

import numpy as np

from secagg.attack import VARIANTS, MaliciousServer
from secagg.demo import listening_line, uploads_line
from secagg.model import init_weights
from secagg.net import open_listener, serve
from secagg.params import CLIENT_IDS
from secagg.server import Server


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the aggregation server on 127.0.0.1.")
    parser.add_argument("--port", type=int, required=True, help="0 picks a free port")
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--attack", choices=VARIANTS, help="play the malicious server")
    parser.add_argument("--target", type=int, choices=CLIENT_IDS, default=1,
                        help="the client to attack (used only with --attack)")
    parser.add_argument("--no-fingerprints", action="store_true",
                        help="use this when the clients run with --no-defence-b")
    parser.add_argument("--seed", type=int, default=0, help="seed of the starting weights")
    parser.add_argument("--learning-rate", type=float, default=0.1)
    parser.add_argument("--dump", type=pathlib.Path, metavar="DIR",
                        help="demonstration instrumentation: write the raw sum of each "
                        "completed round to DIR")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be at least 1")
    return args


def build_server(args: argparse.Namespace) -> Server:
    """Build the honest server, or the malicious one if an attack was chosen."""
    weights = init_weights(args.seed)
    expect_fingerprints = not args.no_fingerprints
    if args.attack is None:
        return Server(weights, args.learning_rate, expect_fingerprints=expect_fingerprints)
    return MaliciousServer(weights, args.learning_rate, args.target,
                           variant=args.attack, expect_fingerprints=expect_fingerprints)


def run(args: argparse.Namespace) -> None:
    server = build_server(args)
    if args.dump is not None:
        args.dump.mkdir(parents=True, exist_ok=True)
    with open_listener(port=args.port) as listener:
        print(listening_line(listener.getsockname()[1]), flush=True)
        outcomes = serve(server, listener, args.rounds,
                         on_event=lambda text: print(text, flush=True))
    for outcome in outcomes:
        if args.dump is not None and outcome.completed:
            np.save(args.dump / f"sum-round{outcome.round_no}.npy", outcome.raw_sum)
        print(uploads_line(outcome.round_no, len(outcome.received_updates)))


def main() -> int:
    args = parse_arguments()
    try:
        run(args)
    except (OSError, OverflowError, ValueError) as error:  # OverflowError: port too large
        print(f"error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
