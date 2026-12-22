"""Run the attack and the defences with six real processes (design specification, section 11)."""

import argparse
import pathlib
import signal
import sys

# Lets the script run from any directory without installing the package.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from secagg.data import IMAGE_SIDE, default_sample
from secagg.demo import (
    SCENARIOS,
    STOP_SIGNALS,
    DemoError,
    as_expected,
    render_image,
    run_scenario,
)
from secagg.enrol import default_home, read_passwords
from secagg.params import CLIENT_IDS, N_CLIENTS

DEFAULT_SCENARIOS = ["honest", "attack", "attack-defence-a", "attack-defence-b", "lr-attack"]


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the demonstration. Create the keys first with setup_keys.py."
    )
    parser.add_argument("--home", type=pathlib.Path, default=default_home(),
                        help="directory of the key files and the roster (default: %(default)s)")
    parser.add_argument("--same-password", action="store_true",
                        help="ask once; all five key files have the same password")
    # "extend" lets the option be repeated as well as given several names at once.
    parser.add_argument("--scenario", nargs="+", action="extend", choices=SCENARIOS,
                        metavar="NAME", help="one or more of: " + ", ".join(SCENARIOS))
    parser.add_argument("--target", type=int, choices=CLIENT_IDS, default=1,
                        help="the client that the attacks aim at")
    args = parser.parse_args()
    if not args.scenario:
        args.scenario = list(DEFAULT_SCENARIOS)
    return args


def in_words(value: bool | None) -> str:
    """Return yes, no, or - when there was nothing to compare."""
    if value is None:
        return "-"
    return "yes" if value else "no"


def what_the_server_sent(attack: str | None, target: int) -> str:
    """Describe the round messages of a scenario in one line (section 10)."""
    if attack is None:
        return "the same round message to all five clients"
    if attack == "suppression":
        return f"the honest model to client {target}, W1 = 0 and b1 = -1 to the others"
    return f"the same weights to all, but learning rate 0 to everyone except client {target}"


def print_images(reconstructed, target: int) -> None:
    """Print the rebuilt image next to the target's real image."""
    real_image, _ = default_sample(target)
    print()
    print(f"  {'rebuilt by the server':<{IMAGE_SIDE}}    real image of client {target}")
    left = render_image(reconstructed).splitlines()
    right = render_image(real_image).splitlines()
    for left_line, right_line in zip(left, right):
        print(f"  {left_line}    {right_line}")


def print_result(result, target: int) -> None:
    """Print the summary of one scenario."""
    scenario = SCENARIOS[result.scenario]
    print(f"  Server sent:                  {what_the_server_sent(scenario.attack, target)}")
    print(f"  Clients that uploaded:        {result.uploads} of {N_CLIENTS}")
    if not result.completed:
        print("  Round:                        aborted, the server has no sum")
    else:
        print(f"  Sum = true sum:               {in_words(result.sum_equals_true_sum)}")
    if result.sum_equals_target_update is not None:
        where = "at W1, b1, W2" if scenario.attack == "suppression" else "at every position"
        equal = in_words(result.sum_equals_target_update)
        print(f"  Sum = client {target}'s own update:  {equal} ({where})")
    if result.reconstructed is not None:
        print(f"  Largest pixel error:          {result.reconstruction_error:.1e}")
        print_images(result.reconstructed, target)
    print(f"  As the design expects:        {in_words(as_expected(result))}")
    print()


def print_table(results) -> None:
    """Print one line for each scenario."""
    row = "{:<20} {:>7}  {:<9} {:<12} {:<14} {}"
    header = row.format(
        "scenario", "uploads", "completed", "= true sum", "= target only", "as expected"
    )
    print(header)
    print("-" * len(header))
    for result in results:
        print(row.format(
            result.scenario,
            result.uploads,
            in_words(result.completed),
            in_words(result.sum_equals_true_sum),
            in_words(result.sum_equals_target_update),
            in_words(as_expected(result)),
        ))


def stop_like_ctrl_c(signal_number, frame) -> None:
    """Signal handler: raise the exception of Ctrl-C, so that run_scenario cleans up.

    Without a handler these signals end the program at once and the processes stay behind.
    A second signal is ignored, because it would interrupt the cleaning up.
    """
    for number in STOP_SIGNALS:
        signal.signal(number, signal.SIG_IGN)
    raise KeyboardInterrupt


def run(args: argparse.Namespace) -> bool:
    """Run the chosen scenarios. Return True if all of them gave the expected result."""
    passwords = read_passwords(same_password=args.same_password, confirm=False)
    results = []
    for number, name in enumerate(args.scenario, start=1):
        print(f"[{number}/{len(args.scenario)}] {name}: {SCENARIOS[name].title}", flush=True)
        result = run_scenario(name, args.home, passwords, target_id=args.target)
        print_result(result, args.target)
        results.append(result)
    print_table(results)
    return all(as_expected(result) for result in results)


def main() -> int:
    args = parse_arguments()
    for number in STOP_SIGNALS:
        signal.signal(number, stop_like_ctrl_c)
    try:
        return 0 if run(args) else 1
    except (DemoError, OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
