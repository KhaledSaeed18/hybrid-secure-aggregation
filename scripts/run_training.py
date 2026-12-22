"""Train with six real processes and compare with unprotected averaging (design sections 8, 9)."""

import argparse
import pathlib
import signal
import sys

REPOSITORY = pathlib.Path(__file__).resolve().parents[1]
# Lets the script run from any directory without installing the package.
sys.path.insert(0, str(REPOSITORY / "src"))

from secagg.demo import STOP_SIGNALS, DemoError, run_training
from secagg.enrol import default_home, read_passwords
from secagg.params import N_CLIENTS

# Rounding is the only difference between the two runs (section 8). It grows slowly over the
# rounds, and with the default settings it stays far below this limit.
MAX_DIFFERENCE = 1e-5


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Train the model over several protected rounds and compare it with "
        "federated averaging without protection. Create the keys first with setup_keys.py."
    )
    parser.add_argument("--home", type=pathlib.Path, default=default_home(),
                        help="directory of the key files and the roster (default: %(default)s)")
    parser.add_argument("--same-password", action="store_true",
                        help="ask once; all five key files have the same password")
    parser.add_argument("--rounds", type=int, default=20)
    parser.add_argument("--learning-rate", type=float, default=0.1)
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
    return path


def print_table(result) -> None:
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
            f"{correct}/{N_CLIENTS}",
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


def stop_like_ctrl_c(signal_number, frame) -> None:
    """Signal handler: raise the exception of Ctrl-C, so that run_training cleans up.

    Without a handler these signals end the program at once and the processes stay behind.
    A second signal is ignored, because it would interrupt the cleaning up.
    """
    for number in STOP_SIGNALS:
        signal.signal(number, signal.SIG_IGN)
    raise KeyboardInterrupt


def run(args: argparse.Namespace) -> bool:
    """Train and print. Return True if all rounds completed and the two models agree."""
    # Checked first, so that a bad path does not waste a whole run.
    plot = None if args.plot is None else check_plot_path(args.plot)
    passwords = read_passwords(same_password=args.same_password, confirm=False)
    result = run_training(args.home, passwords, args.rounds,
                          learning_rate=args.learning_rate, seed=args.seed)
    print_table(result)
    print()
    print(f"Completed rounds:                              "
          f"{result.secure.completed_rounds} of {result.rounds_requested}")
    print(f"Largest difference between the final weights:  {result.difference:.1e}")
    if plot is not None:
        write_plot(result, plot)
        print(f"wrote {plot}")
    all_completed = result.secure.completed_rounds == result.rounds_requested
    return all_completed and result.difference < MAX_DIFFERENCE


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
