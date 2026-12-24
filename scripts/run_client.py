"""Run one client process (design specification, section 6)."""

import argparse
import pathlib
import sys

# Lets the script run from any directory without installing the package.
sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1] / "src"))

from secagg.cli import exit_status
from secagg.client import Client, ClientState
from secagg.data import default_sample
from secagg.enrol import (
    default_home,
    load_identity,
    load_roster,
    load_server_public_key,
    read_password,
)
from secagg.handover import evidence_file_name, save_dump, update_file_name
from secagg.net import connect, run_client
from secagg.params import MAX_CLIENTS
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
    crash_before = None  # the message type of --crash
    reached_crash = False  # whether the client was about to send it

    def handle(self, msg_type, body):
        """Process one message as Client does, then write what it has produced."""
        was_running = self.state is not ClientState.IDLE
        replies = super().handle(msg_type, body)
        if any(reply_type == self.crash_before for reply_type, _ in replies):
            self.reached_crash = True  # run_client stops before sending it
        if self.dump_directory is not None and any(
            reply_type == MsgType.MASKED_UPDATE for reply_type, _ in replies
        ):
            path = self.dump_directory / update_file_name(self.client_id, self.last_round)
            save_dump(path, self.encoded_update)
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
    parser.add_argument("--id", type=int, choices=range(1, MAX_CLIENTS + 1), required=True,
                        metavar="N", help=f"the client id, 1 to {MAX_CLIENTS}; it must be in "
                        "the roster")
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
                        help="take part in rounds that can finish without a few clients; the "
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
    """Load the keys and take part in rounds until the server closes the connection."""
    # The roster first, read once: it says how many clients there are (DS-28), and a wrong id
    # or a recovery that the number does not allow is refused before the password.
    roster = load_roster(args.home)
    cohort = roster.cohort
    print(f"roster: {cohort.n} clients", flush=True)
    cohort.check_id(args.id)
    if args.recovery:
        cohort.check_recovery()
    password = read_password(f"Password for client {args.id}: ")
    signing_key, roster = load_identity(args.home, args.id, password, roster=roster)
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
    client.crash_before = stop_before
    ended_idle = run_client(client, connect(args.host, args.port), stop_before=stop_before,
                            on_event=lambda text: print(text, flush=True))
    if client.reached_crash:
        return  # the crash that was asked for: status 0
    # OSErrors, so they are printed as one line and the exit status is 1.
    if not ended_idle:
        raise ConnectionError("the connection broke in the middle of a round")
    if client.last_round < 0:
        # Turned away, for example by a server that waits for fewer clients.
        raise ConnectionError("the connection ended before the first round began")


def main() -> int:
    args = parse_arguments()
    return exit_status(lambda: run(args))


if __name__ == "__main__":
    sys.exit(main())
