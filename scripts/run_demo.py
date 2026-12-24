"""Run the attack and the defences with real processes (design specification, section 11)."""

import argparse
import pathlib
import sys

# Lets the script run from any directory without installing the package.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from secagg.attack import DIFFERENCE, SAME_MODEL
from secagg.cli import exit_status
from secagg.data import IMAGE_SIDE, default_sample, render_image
from secagg.demo import run_scenario
from secagg.enrol import default_home, load_roster, read_passwords
from secagg.params import DEFAULT_LOCAL_STEPS, MAX_CLIENTS, MAX_LOCAL_STEPS
from secagg.processes import install_stop_handlers
from secagg.results import MAX_RECONSTRUCTION_ERROR, as_expected
from secagg.scenarios import SCENARIOS
from secagg.training import check_local_steps

DEFAULT_SCENARIOS = ["honest", "attack", "attack-defence-a", "attack-defence-b", "lr-attack"]


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run the demonstration. Create the keys first with setup_keys.py."
    )
    parser.add_argument("--home", type=pathlib.Path, default=default_home(),
                        help="directory of the key files and the roster (default: %(default)s)")
    parser.add_argument("--same-password", action="store_true",
                        help="ask once; all key files have the same password")
    # "extend" lets the option be repeated as well as given several names at once.
    parser.add_argument("--scenario", nargs="+", action="extend", choices=SCENARIOS,
                        metavar="NAME", help="one or more of: " + ", ".join(SCENARIOS))
    parser.add_argument("--target", type=int, choices=range(1, MAX_CLIENTS + 1), default=1,
                        metavar="N", help="the client that the attacks aim at, 1 to the number "
                        "of clients in the roster (default: %(default)s)")
    parser.add_argument("--local-steps", type=int, default=DEFAULT_LOCAL_STEPS, metavar="N",
                        help="training steps of each client in a round, "
                        f"1 to {MAX_LOCAL_STEPS} (default: %(default)s)")
    args = parser.parse_args()
    if not args.scenario:
        args.scenario = list(DEFAULT_SCENARIOS)
    return args


def in_words(value: bool | None) -> str:
    """Return yes, no, or - when there was nothing to compare."""
    if value is None:
        return "-"
    return "yes" if value else "no"


def what_the_server_sent(attack: str | None, target: int, n: int) -> str:
    """Describe the round messages of a scenario in one line (section 10)."""
    if attack is None:
        return f"the same round message to all {n} clients"
    if attack == "suppression":
        return f"the honest model to client {target}, W1 = 0 and b1 = -1 to the others"
    if attack == DIFFERENCE:
        return f"the same model in two rounds; client {target} is declared missing in the second"
    if attack == SAME_MODEL:
        return f"the same rigged model to all {n} clients"
    return f"the same weights to all, but learning rate 0 to everyone except client {target}"


def print_images(reconstructed, target: int, label: str = "rebuilt by the server") -> None:
    """Print the rebuilt image next to the target's real image."""
    real_image, _ = default_sample(target)
    print()
    print(f"  {label:<{IMAGE_SIDE}}    real image of client {target}")
    left = render_image(reconstructed).splitlines()
    right = render_image(real_image).splitlines()
    for left_line, right_line in zip(left, right):
        print(f"  {left_line}    {right_line}")


def verdict(result, target: int) -> str:
    """Return yes or no. A limit that the design states is not a success of the protection."""
    expected = as_expected(result, target)
    if expected and SCENARIOS[result.scenario].attack in (DIFFERENCE, SAME_MODEL):
        return "limit shown"
    return in_words(expected)


def print_result(result, target: int) -> None:
    """Print the summary of one scenario."""
    scenario = SCENARIOS[result.scenario]
    sent = what_the_server_sent(scenario.attack, target, result.cohort.n)
    print(f"  Server sent:                  {sent}")
    print(f"  Clients that uploaded:        {result.uploads} of {result.cohort.n}")
    if result.survivors is not None:
        print(f"  Updates in the sum:           clients {', '.join(map(str, result.survivors))}")
    if not result.completed:
        print("  Round:                        aborted, the server has no sum")
    else:
        print(f"  Sum = true sum:               {in_words(result.sum_equals_true_sum)}")
    if result.sum_equals_target_update is not None:
        where = "at W1, b1, W2" if scenario.attack == "suppression" else "at every position"
        equal = in_words(result.sum_equals_target_update)
        if scenario.attack == DIFFERENCE:
            print(f"  Sum 1 - sum 2 = client {target}'s update: {equal} ({where})")
        else:
            print(f"  Sum = client {target}'s own update:  {equal} ({where})")
    if result.images_rebuilt is not None:
        print(f"  Images rebuilt:               {images_in_words(result)}")
    if result.reconstructed is not None:
        print(f"  Largest pixel error:          {result.reconstruction_error:.1e}")
        label = "rebuilt by the server"
        if scenario.attack == SAME_MODEL:
            mixed = result.reconstruction_error > MAX_RECONSTRUCTION_ERROR
            label = f"client {target}'s bin" + (", a mixture" if mixed else "")
        print_images(result.reconstructed, target, label)
    if result.evidence_records is not None:
        # A client writes a record only after checking it, and each file was checked again here.
        print(f"  Evidence records:             {result.evidence_records} written and verified")
    print(f"  As the design expects:        {verdict(result, target)}")
    print()


def images_in_words(result) -> str:
    """Name the clients whose images the same-model attack rebuilt, and the expected ones."""
    def clients(ids):
        return "clients " + ", ".join(map(str, ids)) if ids else "none"
    if result.images_expected is None:
        return f"{clients(result.images_rebuilt)} (not checked with several steps)"
    expected = ", ".join(map(str, result.images_expected)) or "none"
    return f"{clients(result.images_rebuilt)} (expected {expected})"


def print_table(results, target: int) -> None:
    """Print one line for each scenario."""
    width = max(20, *(len(result.scenario) for result in results))
    row = "{:<" + str(width) + "} {:>7}  {:<9} {:<12} {:<14} {}"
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
            verdict(result, target),
        ))


def run(args: argparse.Namespace) -> bool:
    """Run the chosen scenarios. Return True if all of them gave the expected result."""
    check_local_steps(args.local_steps)  # before anybody types a password
    # The number of clients comes from the roster (DS-28). Whatever does not fit it is refused
    # now, before anybody types a password.
    cohort = load_roster(args.home).cohort
    print(f"roster: {cohort.n} clients")
    cohort.check_id(args.target)
    for name in args.scenario:
        try:
            SCENARIOS[name].check_cohort(cohort)
        except ValueError as error:
            raise ValueError(f"{name}: {error}") from None
    # Only a signed scenario needs the server's password (section 12a).
    with_server = any(SCENARIOS[name].signed for name in args.scenario)
    passwords = read_passwords(
        cohort, same_password=args.same_password, confirm=False, with_server=with_server
    )
    if args.local_steps != DEFAULT_LOCAL_STEPS:
        print(f"Every client does {args.local_steps} local training steps in a round.")
    results = []
    for number, name in enumerate(args.scenario, start=1):
        print(f"[{number}/{len(args.scenario)}] {name}: {SCENARIOS[name].title}", flush=True)
        result = run_scenario(
            name, args.home, passwords, target_id=args.target, local_steps=args.local_steps
        )
        print_result(result, args.target)
        results.append(result)
    print_table(results, args.target)
    return all(as_expected(result, args.target) for result in results)


def main() -> int:
    args = parse_arguments()
    install_stop_handlers()
    return exit_status(lambda: run(args))


if __name__ == "__main__":
    sys.exit(main())
