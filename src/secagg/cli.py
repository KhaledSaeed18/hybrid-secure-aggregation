"""What all scripts have in common: how an error becomes a message and an exit status."""

import sys

from secagg.errors import DemoError, KeyFileError, ProtocolError

# These can come from the user's input, files or network, so they get one line of text. Any
# other exception is a programming error and keeps its traceback. OverflowError: a bad port.
EXPECTED_ERRORS = (DemoError, KeyFileError, ProtocolError, OSError, OverflowError, ValueError)


def exit_status(action) -> int:
    """Call `action` and return the exit status of the script: 0 for success, else 1.

    An action that returns False has run to its end, but without the wanted result.
    """
    try:
        return 1 if action() is False else 0
    except EXPECTED_ERRORS as error:
        print(f"error: {error}", file=sys.stderr)
    except KeyboardInterrupt:
        print("error: interrupted", file=sys.stderr)
    return 1
