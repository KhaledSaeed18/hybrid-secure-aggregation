"""What the processes of the demonstration hand over: handover.py."""
import stat

import numpy as np
import pytest

from secagg import handover


def test_the_listening_line_gives_the_port_back():
    """handover.py: demo.py reads exactly the line that the server prints."""
    assert handover.LISTENING_LINE.fullmatch(handover.listening_line(50123))[1] == "50123"


@pytest.mark.parametrize("survivors", [(1, 2, 3, 4, 5), (2, 4, 5), None])
def test_the_report_of_a_round_is_read_back(survivors):
    """handover.py: the number of uploads and the clients in the sum, or None for no sum."""
    lines = [handover.uploads_line(0, 4), handover.survivors_line(0, survivors)]
    assert handover.last_round(lines) == (4, survivors)


def test_the_last_round_counts():
    """handover.py: of several rounds, last_round returns the last one."""
    lines = []
    for round_no, uploads, survivors in [(0, 5, (1, 2, 3, 4, 5)), (1, 4, (2, 3, 4, 5))]:
        lines += [handover.uploads_line(round_no, uploads),
                  handover.survivors_line(round_no, survivors)]
    assert handover.last_round(lines) == (4, (2, 3, 4, 5))


def test_other_lines_are_not_read_as_a_report():
    """handover.py: uploads is None when the server ended without a report."""
    lines = [handover.listening_line(1), "round 0: start", "x " + handover.uploads_line(0, 5)]
    assert handover.last_round(lines) == (None, None)


def test_every_party_and_round_has_its_own_file_name():
    """handover.py: no file of one party or round overwrites another one."""
    names = [handover.sum_file_name(r) for r in range(3)]
    for name in (handover.update_file_name, handover.evidence_file_name):
        names += [name(i, r) for i in range(1, 6) for r in range(3)]
    assert len(set(names)) == len(names) == 33


def test_save_dump_writes_a_private_file(tmp_path):
    """handover.py: mode 0600, also when an older file had a wider mode."""
    path = tmp_path / "dump.npy"
    path.write_bytes(b"old")
    path.chmod(0o644)
    array = np.arange(5, dtype=np.uint32)
    handover.save_dump(path, array)
    assert stat.S_IMODE(path.stat().st_mode) == 0o600
    assert np.array_equal(np.load(path), array)
