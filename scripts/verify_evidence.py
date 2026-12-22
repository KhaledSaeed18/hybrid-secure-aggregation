"""Check an evidence record with public keys only (design specification, section 12a)."""

import argparse
import pathlib
import sys

# Lets the script run from any directory without installing the package.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from secagg.enrol import default_home, load_roster, load_server_public_key
from secagg.errors import KeyFileError, ProtocolError
from secagg.evidence import parse_evidence, verify_evidence

SHOWN_HEX_DIGITS = 16  # enough to see that two fingerprints differ


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Check a record which says that the server sent different round messages. "
        "No password is needed, because only public keys are used."
    )
    parser.add_argument("file", type=pathlib.Path, metavar="FILE")
    parser.add_argument("--home", type=pathlib.Path, default=default_home(),
                        help="directory of the roster and the server's public key "
                        "(default: %(default)s)")
    return parser.parse_args()


def run(args: argparse.Namespace) -> bool:
    """Print what the record says and whether it holds."""
    evidence = parse_evidence(args.file.read_bytes())
    # DS-5: the keys come from our own disk. A record cannot bring its own keys.
    roster = load_roster(args.home)
    server_key = load_server_public_key(args.home)

    print(f"round {evidence.round_no}")
    for statement in (evidence.first, evidence.second):
        shown = statement.h.hex()[:SHOWN_HEX_DIGITS]
        print(f"client {statement.client_id} received a round message with fingerprint {shown}...")
    valid = verify_evidence(evidence, server_key, roster)
    if valid:
        print("VALID: the server signed two different round messages in this round")
    else:
        print("NOT VALID: this record proves nothing")
    return valid


def main() -> int:
    args = parse_arguments()
    try:
        return 0 if run(args) else 1
    except (KeyFileError, OSError, ProtocolError, ValueError) as error:
        print(f"error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 1


if __name__ == "__main__":
    sys.exit(main())
