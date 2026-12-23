"""The exit status of the scripts: cli.py."""
import pytest

from secagg.cli import exit_status
from secagg.errors import DemoError, KeyFileError, ProtocolError


def raising(error):
    """An action that raises the error."""
    def action():
        raise error
    return action


@pytest.mark.parametrize("returned, status", [(None, 0), (True, 0), (False, 1)])
def test_the_status_follows_what_the_action_returns(returned, status, capsys):
    """cli.py: only False means that the wanted result was not reached."""
    assert exit_status(lambda: returned) == status
    assert capsys.readouterr() == ("", "")


@pytest.mark.parametrize("error", [
    DemoError("no result"), KeyFileError("no result"), ProtocolError("no result"),
    OSError("no result"), OverflowError("no result"), ValueError("no result"),
])
def test_an_expected_error_becomes_one_line(error, capsys):
    """Interfaces: exit status 1 and a one-line message, no traceback."""
    assert exit_status(raising(error)) == 1
    assert capsys.readouterr() == ("", "error: no result\n")


def test_ctrl_c_becomes_one_line(capsys):
    """cli.py: an interruption is no traceback either."""
    assert exit_status(raising(KeyboardInterrupt())) == 1
    assert capsys.readouterr().err == "error: interrupted\n"


def test_a_programming_error_stays_visible():
    """cli.py: any other exception keeps its traceback."""
    with pytest.raises(TypeError):
        exit_status(raising(TypeError("a bug")))
