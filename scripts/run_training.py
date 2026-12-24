"""Train with real processes and compare with unprotected averaging (design sections 8, 9)."""

import argparse
import pathlib
import sys

REPOSITORY = pathlib.Path(__file__).resolve().parents[1]
# Lets the script run from any directory without installing the package.
sys.path.insert(0, str(REPOSITORY / "src"))

from secagg.cli import exit_status
from secagg.demo import run_training
from secagg.enrol import default_home, load_roster, read_passwords
from secagg.params import CLIP, DEFAULT_LOCAL_STEPS, MAX_LOCAL_STEPS
from secagg.processes import install_stop_handlers
from secagg.training import ROUNDING_BOUND, check_local_steps


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Train the model over several protected rounds and compare it with "
        "federated averaging without protection. Create the keys first with setup_keys.py."
    )
    parser.add_argument("--home", type=pathlib.Path, default=default_home(),
                        help="directory of the key files and the roster (default: %(default)s)")
    parser.add_argument("--same-password", action="store_true",
                        help="ask once; every key file has the same password")
    parser.add_argument("--rounds", type=int, default=20)
    parser.add_argument("--learning-rate", type=float, default=0.1)
    parser.add_argument("--local-steps", type=int, default=DEFAULT_LOCAL_STEPS, metavar="N",
                        help="training steps of each client in a round, "
                        f"1 to {MAX_LOCAL_STEPS} (default: %(default)s)")
    parser.add_argument("--seed", type=int, default=0, help="seed of the starting weights")
    parser.add_argument("--plot", type=pathlib.Path, metavar="FILE",
                        help="also write a picture of the two loss curves, outside the repository")
    return parser.parse_args()


def check_plot_path(path: pathlib.Path) -> pathlib.Path:
    """Return the full path of the picture. ValueError if it cannot be written there."""
    # resolve() follows links, so a link cannot hide a place inside the repository.
    path = path.resolve()
    if path.is_relative_to(REPOSITORY):
        raise ValueError("the plot file must not lie inside the repository")
    if not path.parent.is_dir():
        raise ValueError("the directory of the plot file does not exist")
    if path.is_dir():
        raise ValueError("the plot file is a directory")
    # Imported here because only a run with a plot needs it.
    from matplotlib.backend_bases import FigureCanvasBase
    if path.suffix[1:].lower() not in FigureCanvasBase.get_supported_filetypes():
        raise ValueError("the plot file needs the ending of a picture format, such as .png")
    return path


def print_table(result, n: int) -> None:
    """Print the starting model and then one line for each completed round."""
    row = "{:>5}  {:>14}  {:>10}  {:>7}"
    header = row.format("round", "protected loss", "plain loss", "correct")
    print(header)
    print("-" * len(header))
    lines = zip(result.secure.losses, result.plain.losses, result.secure.correct)
    for number, (secure_loss, plain_loss, correct) in enumerate(lines):
        print(row.format(
            "start" if number == 0 else number,
            f"{secure_loss:.6f}",
            f"{plain_loss:.6f}",
            f"{correct}/{n}",
        ))


def write_plot(result, path: pathlib.Path) -> None:
    """Draw the two loss curves."""
    # Imported here because nothing else needs it. "Agg" draws to a file, without a window.
    import matplotlib
    matplotlib.use("Agg")
    from matplotlib import pyplot

    figure, axes = pyplot.subplots()
    axes.plot(result.plain.losses, linewidth=4, alpha=0.4, label="plain averaging")
    # Dashed and on top, because the two curves lie on each other.
    axes.plot(result.secure.losses, linestyle="--", color="black", label="protected")
    axes.set_xlabel("completed rounds")
    axes.set_ylabel("mean loss")
    axes.xaxis.get_major_locator().set_params(integer=True)
    axes.legend()
    figure.savefig(path)
    pyplot.close(figure)


def run(args: argparse.Namespace) -> bool:
    """Train and print. Return True if every round completed and agrees with plain averaging."""
    # Checked first, so that a bad number or path does not waste a whole run.
    check_local_steps(args.local_steps)
    plot = None if args.plot is None else check_plot_path(args.plot)
    cohort = load_roster(args.home).cohort  # the number of clients (DS-28)
    print(f"roster: {cohort.n} clients")
    passwords = read_passwords(cohort, same_password=args.same_password, confirm=False)
    result = run_training(args.home, passwords, args.rounds,
                          learning_rate=args.learning_rate, local_steps=args.local_steps,
                          seed=args.seed)
    if args.local_steps != DEFAULT_LOCAL_STEPS:
        print(f"Every client does {args.local_steps} local training steps in a round.")
    print_table(result, cohort.n)
    print()
    print(f"Completed rounds:                              "
          f"{result.secure.completed_rounds} of {result.rounds_requested}")
    print(f"Largest difference between the final weights:  {result.difference:.1e}")
    print(f"Largest error of a single round:               {result.check.largest_error:.1e}"
          f" (rounding allows {ROUNDING_BOUND:.1e})")
    print(f"Largest value of an update:                    {result.check.largest_update:.4g}"
          f" (clipped above {CLIP:g})")
    if plot is not None:
        write_plot(result, plot)
        print(f"wrote {plot}")
    all_completed = result.secure.completed_rounds == result.rounds_requested
    return all_completed and result.check.ok


def main() -> int:
    args = parse_arguments()
    install_stop_handlers()
    return exit_status(lambda: run(args))


if __name__ == "__main__":
    sys.exit(main())
