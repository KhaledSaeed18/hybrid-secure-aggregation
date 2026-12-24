"""Create the encrypted key files and the roster (design specification, sections 3 and 12a)."""

import argparse
import pathlib
import sys

# Lets the script run from any directory without installing the package.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from secagg.cli import exit_status
from secagg.cohort import Cohort
from secagg.enrol import (
    LeftoverFilesError,
    check_new_setup,
    create_keys,
    default_home,
    key_file_path,
    leftover_key_files,
    read_passwords,
    roster_path,
    server_key_path,
    server_public_path,
)
from secagg.params import DEFAULT_CLIENTS, MAX_CLIENTS, MIN_CLIENTS


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create the signing keys of every client and the roster. Passwords are "
        "asked for at the terminal, or read from standard input, one per line."
    )
    parser.add_argument("--home", type=pathlib.Path, default=default_home(),
                        help="directory for the key files and the roster (default: %(default)s)")
    parser.add_argument("--clients", type=int, default=DEFAULT_CLIENTS, metavar="N",
                        choices=range(MIN_CLIENTS, MAX_CLIENTS + 1),
                        help=f"number of clients, {MIN_CLIENTS} to {MAX_CLIENTS} "
                        "(default: %(default)s)")
    parser.add_argument("--same-password", action="store_true",
                        help="ask once and use the same password for every key file")
    parser.add_argument("--server-key", action="store_true",
                        help="also create the server's signing key, for signed round messages")
    parser.add_argument("--overwrite", action="store_true",
                        help="replace existing key files, and delete those of clients above "
                        "N; the old keys are lost")
    return parser.parse_args()


def run(args: argparse.Namespace) -> None:
    """Check the directory, ask for the passwords, write the files and name them."""
    cohort = Cohort(args.clients)
    # Before any password, so that nobody types passwords for a set-up that fails.
    try:
        check_new_setup(
            args.home, cohort, with_server=args.server_key, overwrite=args.overwrite
        )
    except FileExistsError as error:
        raise FileExistsError(f"{error} (use --overwrite to replace the keys)") from error
    leftovers = leftover_key_files(args.home, cohort) if args.overwrite else []
    for path in leftovers:
        print(f"will delete {path}: it belongs to a set-up for more clients")
    passwords = read_passwords(
        cohort, same_password=args.same_password, confirm=True, with_server=args.server_key
    )
    try:
        create_keys(args.home, passwords, overwrite=args.overwrite)
    except FileExistsError as error:
        raise FileExistsError(f"{error} (use --overwrite to replace the keys)") from error
    except LeftoverFilesError:
        # The new set-up is complete; only some old files are left. Name everything.
        _print_written(args, cohort)
        raise
    _print_written(args, cohort)
    for path in leftovers:
        print(f"deleted {path}")


def _print_written(args: argparse.Namespace, cohort: Cohort) -> None:
    """Name the files of the new set-up, never a password or key."""
    for client_id in cohort.ids:
        print(f"wrote {key_file_path(args.home, client_id)}")
    print(f"wrote {roster_path(args.home)}")
    if args.server_key:
        print(f"wrote {server_key_path(args.home)}")
        print(f"wrote {server_public_path(args.home)}")


def main() -> int:
    args = parse_arguments()
    return exit_status(lambda: run(args))


if __name__ == "__main__":
    sys.exit(main())
