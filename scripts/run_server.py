"""Run the server process: honest, or malicious with --attack (design sections 6, 10, 12d)."""

import argparse
import pathlib
import sys

# Lets the script run from any directory without installing the package.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from secagg.attack import DIFFERENCE, SAME_MODEL, VARIANTS, build_server
from secagg.cli import exit_status
from secagg.enrol import default_home, load_server_key, read_password
from secagg.handover import (
    listening_line,
    save_dump,
    sum_file_name,
    survivors_line,
    uploads_line,
)
from secagg.model import init_weights
from secagg.net import open_listener, serve
from secagg.cohort import Cohort
from secagg.params import (
    DEFAULT_CLIENTS,
    DEFAULT_LOCAL_STEPS,
    MAX_CLIENTS,
    MAX_LOCAL_STEPS,
    MIN_CLIENTS,
)
from secagg.training import check_local_steps


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Run the aggregation server on 127.0.0.1.")
    parser.add_argument("--port", type=int, required=True, help="0 picks a free port")
    parser.add_argument("--clients", type=int, default=DEFAULT_CLIENTS, metavar="N",
                        choices=range(MIN_CLIENTS, MAX_CLIENTS + 1),
                        help=f"how many clients to wait for, {MIN_CLIENTS} to {MAX_CLIENTS}; each "
                        "client takes the number from its own roster (default: %(default)s)")
    parser.add_argument("--rounds", type=int, default=1)
    parser.add_argument("--attack", choices=(*VARIANTS, DIFFERENCE, SAME_MODEL),
                        help="play the malicious server; difference compares the sums of two "
                        "rounds and needs --recovery; same_model sends everyone the same "
                        "rigged model")
    parser.add_argument("--target", type=int, default=1, metavar="N",
                        help="the client to attack, 1 to the number of clients (used only with "
                        "--attack)")
    parser.add_argument("--no-fingerprints", action="store_true",
                        help="use this when the clients run with --no-defence-b")
    parser.add_argument("--recovery", action="store_true",
                        help="finish a round without a few clients that disappear, at least "
                        "four clients needed; the clients need --recovery too")
    parser.add_argument("--no-defence-a", action="store_true",
                        help="use this with --recovery when the clients run with --no-defence-a")
    parser.add_argument("--signed", action="store_true",
                        help="sign every round message; the password of the server's key is "
                        "asked for at the terminal, or read as one line from standard input")
    parser.add_argument("--home", type=pathlib.Path, default=default_home(),
                        help="directory of the server's key, used only with --signed "
                        "(default: %(default)s)")
    parser.add_argument("--seed", type=int, default=0, help="seed of the starting weights")
    parser.add_argument("--learning-rate", type=float, default=0.1)
    parser.add_argument("--local-steps", type=int, default=DEFAULT_LOCAL_STEPS, metavar="N",
                        help="training steps of each client in a round, "
                        f"1 to {MAX_LOCAL_STEPS} (default: %(default)s)")
    parser.add_argument("--dump", type=pathlib.Path, metavar="DIR",
                        help="demonstration instrumentation: write the raw sum of each "
                        "completed round to DIR")
    args = parser.parse_args()
    if args.rounds < 1:
        parser.error("--rounds must be at least 1")
    if args.no_defence_a and not args.recovery:
        parser.error("--no-defence-a needs --recovery")
    if args.attack == DIFFERENCE and not args.recovery:
        parser.error("--attack difference needs --recovery")
    if not 1 <= args.target <= args.clients:
        parser.error(f"--target must be 1 to {args.clients}")
    if args.recovery and not Cohort(args.clients).allows_recovery:
        parser.error(f"--recovery needs at least {MIN_CLIENTS + 1} clients")
    return args


def run(args: argparse.Namespace) -> None:
    """Serve the rounds, then print and write what came out of them."""
    # The clients check this too, but their reason stays with them (section 4). NaN fails as well.
    if not 0.0 <= args.learning_rate <= 1.0:
        raise ValueError("the learning rate must be from 0 to 1")
    check_local_steps(args.local_steps)
    signing_key = None
    if args.signed:
        signing_key = load_server_key(args.home, read_password("Password for the server: "))
    server = build_server(
        init_weights(args.seed),
        args.learning_rate,
        attack=args.attack,
        target_id=args.target,
        recovery=args.recovery,
        expect_fingerprints=not args.no_fingerprints,
        expect_defence_a=not args.no_defence_a,
        signing_key=signing_key,
        local_steps=args.local_steps,
        cohort=Cohort(args.clients),
    )
    if args.dump is not None:
        args.dump.mkdir(parents=True, exist_ok=True)
    with open_listener(port=args.port) as listener:
        print(listening_line(listener.getsockname()[1]), flush=True)
        outcomes = serve(server, listener, args.rounds,
                         on_event=lambda text: print(text, flush=True))
    for outcome in outcomes:
        if args.dump is not None and outcome.completed:
            save_dump(args.dump / sum_file_name(outcome.round_no), outcome.raw_sum)
        print(uploads_line(outcome.round_no, len(outcome.received_updates)))
        if args.recovery:
            print(survivors_line(outcome.round_no, outcome.survivors))


def main() -> int:
    args = parse_arguments()
    return exit_status(lambda: run(args))


if __name__ == "__main__":
    sys.exit(main())
