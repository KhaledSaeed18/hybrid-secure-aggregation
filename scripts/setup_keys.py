"""Create the encrypted key files and the roster (design specification, sections 3 and 12a)."""

import argparse
import pathlib
import sys

# Lets the script run from any directory without installing the package.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from secagg.enrol import (
    create_keys,
    default_home,
    key_file_path,
    read_passwords,
    roster_path,
    server_key_path,
    server_public_path,
)
from secagg.errors import KeyFileError
from secagg.params import CLIENT_IDS


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Create the signing keys of the five clients. Passwords are asked for at "
        "the terminal, or read from standard input, one per line."
    )
    parser.add_argument("--home", type=pathlib.Path, default=default_home(),
                        help="directory for the key files and the roster (default: %(default)s)")
    parser.add_argument("--same-password", action="store_true",
                        help="ask once and use the same password for every key file")
    parser.add_argument("--server-key", action="store_true",
                        help="also create the server's signing key, for signed round messages")
    parser.add_argument("--overwrite", action="store_true",
                        help="replace existing key files; the old keys are lost")
    return parser.parse_args()


def main() -> int:
    args = parse_arguments()
    try:
        passwords = read_passwords(
            same_password=args.same_password, confirm=True, with_server=args.server_key
        )
        create_keys(args.home, passwords, overwrite=args.overwrite)
    except FileExistsError as error:
        print(f"error: {error} (use --overwrite to replace the keys)", file=sys.stderr)
        return 1
    except (KeyFileError, OSError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 1
    for client_id in CLIENT_IDS:
        print(f"wrote {key_file_path(args.home, client_id)}")
    print(f"wrote {roster_path(args.home)}")
    if args.server_key:
        print(f"wrote {server_key_path(args.home)}")
        print(f"wrote {server_public_path(args.home)}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
