"""Run one client process (design specification, section 6)."""

import argparse
import pathlib
import sys

# Lets the script run from any directory without installing the package.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from secagg.client import Client
from secagg.data import default_sample
from secagg.demo import save_dump
from secagg.enrol import default_home, load_identity, read_password
from secagg.errors import KeyFileError
from secagg.net import connect, run_client
from secagg.params import CLIENT_IDS
from secagg.wire import MsgType


class DumpingClient(Client):
    """A client that also writes each encoded update to a file.

    For the demonstration only: the file holds what the masks are there to hide. This is
    kept here, outside client.py, so that the protocol code never writes an update.
    """

    dump_directory = None

    def handle(self, msg_type, body):
        replies = super().handle(msg_type, body)
        if any(reply_type == MsgType.MASKED_UPDATE for reply_type, _ in replies):
            name = f"update-client{self.client_id}-round{self.last_round}.npy"
            save_dump(self.dump_directory / name, self.encoded_update)
        return replies


def parse_arguments() -> argparse.Namespace:
    parser = argparse.ArgumentParser(
        description="Run one client. Its password is asked for at the terminal, or read as "
        "one line from standard input."
    )
    parser.add_argument("--id", type=int, choices=CLIENT_IDS, required=True)
    parser.add_argument("--port", type=int, required=True)
    parser.add_argument("--host", default="127.0.0.1")
    parser.add_argument("--home", type=pathlib.Path, default=default_home(),
                        help="directory of the key files and the roster (default: %(default)s)")
    parser.add_argument("--no-defence-a", action="store_true",
                        help="do not bind the mask keys to the round message")
    parser.add_argument("--no-defence-b", action="store_true",
                        help="do not compare signed fingerprints before the upload")
    parser.add_argument("--dump", type=pathlib.Path, metavar="DIR",
                        help="demonstration instrumentation: write the encoded update of each "
                        "upload to DIR, unmasked")
    return parser.parse_args()


def run(args: argparse.Namespace) -> None:
    password = read_password(f"Password for client {args.id}: ")
    signing_key, roster = load_identity(args.home, args.id, password)
    # DS-1: the defence switches come from this command line and from nowhere else.
    client_class = Client if args.dump is None else DumpingClient
    client = client_class(args.id, signing_key, roster, default_sample(args.id),
                          defence_a=not args.no_defence_a, defence_b=not args.no_defence_b)
    if args.dump is not None:
        args.dump.mkdir(parents=True, exist_ok=True)
        client.dump_directory = args.dump
    # run_client closes the socket on every path.
    ended_idle = run_client(client, connect(args.host, args.port),
                            on_event=lambda text: print(text, flush=True))
    if not ended_idle:
        # An OSError, so main prints it as one line and exits with status 1.
        raise ConnectionError("the connection broke in the middle of a round")


def main() -> int:
    args = parse_arguments()
    try:
        run(args)
    except (KeyFileError, OSError, OverflowError, ValueError) as error:  # OverflowError: bad port
        print(f"error: {error}", file=sys.stderr)
        return 1
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
