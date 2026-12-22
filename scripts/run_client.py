"""Run one client process (design specification, section 6)."""

import argparse
import pathlib
import sys

# Lets the script run from any directory without installing the package.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from secagg.client import Client, ClientState
from secagg.data import default_sample
from secagg.demo import evidence_file_name, save_dump
from secagg.enrol import (
    default_home,
    load_identity,
    load_server_public_key,
    read_password,
)
from secagg.errors import KeyFileError
from secagg.net import connect, run_client
from secagg.params import CLIENT_IDS
from secagg.wire import MsgType


# The message before which a client with --crash stops. A client that has uploaded next sends its
# signature of the survivor list.
CRASH_POINTS = {
    "before-upload": MsgType.MASKED_UPDATE,
    "after-upload": MsgType.SURVIVOR_SIG,
}


class WritingClient(Client):
    """A client that also writes files, each kind only if its directory is set.

    The dump of the encoded updates is for the demonstration only: it holds what the masks
    are there to hide. An evidence record holds only public data (section 12a). This is kept
    here, outside client.py, so that the protocol code never writes a file.
    """

    dump_directory = None
    evidence_directory = None

    def handle(self, msg_type, body):
        was_running = self.state is not ClientState.IDLE
        replies = super().handle(msg_type, body)
        if self.dump_directory is not None and any(
            reply_type == MsgType.MASKED_UPDATE for reply_type, _ in replies
        ):
            name = f"update-client{self.client_id}-round{self.last_round}.npy"
            save_dump(self.dump_directory / name, self.encoded_update)
        round_ended = was_running and self.state is ClientState.IDLE
        if self.evidence_directory is not None and round_ended and self.evidence is not None:
            path = self.evidence_directory / evidence_file_name(self.client_id, self.last_round)
            path.write_bytes(self.evidence.encode())
            print(f"wrote {path}", flush=True)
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
    parser.add_argument("--signed", action="store_true",
                        help="accept only round messages signed by the server, whose public key "
                        "is read from the key directory")
    parser.add_argument("--evidence", type=pathlib.Path, metavar="DIR",
                        help="with --signed: write a record to DIR when the server sent "
                        "different round messages")
    parser.add_argument("--recovery", action="store_true",
                        help="take part in rounds that can finish without up to two clients; the "
                        "server needs --recovery too")
    parser.add_argument("--crash", choices=CRASH_POINTS,
                        help="demonstration instrumentation: close the connection at this point "
                        "of the first round, like a crashed process")
    args = parser.parse_args()
    if args.evidence is not None and not args.signed:
        parser.error("--evidence needs --signed")
    if args.crash == "after-upload" and not args.recovery:
        parser.error("--crash after-upload needs --recovery")
    return args


def run(args: argparse.Namespace) -> None:
    password = read_password(f"Password for client {args.id}: ")
    signing_key, roster = load_identity(args.home, args.id, password)
    server_key = load_server_public_key(args.home) if args.signed else None
    # DS-1: all switches come from this command line and from nowhere else.
    client = WritingClient(args.id, signing_key, roster, default_sample(args.id),
                           defence_a=not args.no_defence_a, defence_b=not args.no_defence_b,
                           server_key=server_key, recovery=args.recovery)
    if args.dump is not None:
        args.dump.mkdir(parents=True, exist_ok=True)
        client.dump_directory = args.dump
    if args.evidence is not None:
        args.evidence.mkdir(parents=True, exist_ok=True)
        client.evidence_directory = args.evidence
    # run_client closes the socket on every path.
    stop_before = CRASH_POINTS.get(args.crash)
    ended_idle = run_client(client, connect(args.host, args.port), stop_before=stop_before,
                            on_event=lambda text: print(text, flush=True))
    if not ended_idle and stop_before is None:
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
