"""
Unit tests for tests/common/connections/console_reader.py.

The line is faked: each read returns the next chunk, then nothing. Time is faked too, so the
settle and silence waits take no real time. Follows the repo unit-test convention
(unit_test_*.py, run with --noconftest).
"""

import collections
import os
import sys

import pytest

_TEST_DIR = os.path.dirname(os.path.abspath(__file__))
_REPO_ROOT = os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.dirname(_TEST_DIR)))
)
if _REPO_ROOT not in sys.path:
    sys.path.insert(0, _REPO_ROOT)

from tests.common.connections import console_reader  # noqa: E402
from tests.common.connections.console_reader import ConsoleReader, LineState  # noqa: E402

# Text seen on BJW SONiC console servers: the server's login banner, then its answer.
BANNER = "Linux bjw-can-7215-10 6.1.0-29-2-arm64 #1 SMP Debian 6.1.123-1 (2025-01-02) aarch64\r\n\r\n"
CONNECTED_LOGIN = ("Successful connection to line [14]\r\nPress ^A ^X to disconnect\r\n\r\r\n\r\r\r\n"
                   "bjw-can-720dt-2 login: ")


class FakeTime(object):
    def __init__(self):
        self.now = 0.0

    def monotonic(self):
        return self.now

    def sleep(self, seconds):
        self.now += seconds


@pytest.fixture(autouse=True)
def clock(monkeypatch):
    fake = FakeTime()
    monkeypatch.setattr(console_reader, "time", fake)
    return fake


def make_reader(chunks, **kwargs):
    """A reader on a line that returns ``chunks``, one per read, then nothing; an exception is raised."""
    queue = collections.deque(chunks)

    def read():
        item = queue.popleft() if queue else ""
        if isinstance(item, Exception):
            raise item
        return item

    return ConsoleReader(read, **kwargs)


def reads(reader, count):
    return [reader.read() for _ in range(count)]


def settle(reader, quiet_reads=10):
    """Read through quiet_reads empty reads (2 s, longer than SETTLE_S), and return the state."""
    for _ in range(quiet_reads):
        reader.read()
    return reader.state


def test_login_prompt_after_console_server_connects():
    reader = make_reader([CONNECTED_LOGIN])
    assert reader.read() is LineState.RECEIVING
    assert settle(reader) is LineState.LOGIN
    assert reader.connected


def test_prompt_split_across_reads_is_not_acted_on_half_read():
    reader = make_reader(["bjw-can-720dt-2 log", "", "in: "])
    assert reads(reader, 3) == [LineState.RECEIVING] * 3
    assert settle(reader) is LineState.LOGIN


@pytest.mark.parametrize("notice", [
    "Cannot connect: line [4] is busy",
    "Cannot connect: line [78] is busy",
    "Cannot connect: line [104] is busy",
    "Port is in use. Closing connection...",
    "Sorry, port is busy!",
])
def test_busy_notice(notice):
    reader = make_reader([notice + "\r\n"])
    assert reader.read() is LineState.BUSY


def test_busy_notice_after_the_banner():
    reader = make_reader([BANNER, "", "", "Cannot connect: line [14] is busy\r\n"])
    assert reads(reader, 4) == [LineState.RECEIVING] * 3 + [LineState.BUSY]


def test_busy_notice_split_across_reads():
    reader = make_reader(["Cannot connect: li", "ne [14] is busy\r\n"])
    assert reads(reader, 2) == [LineState.RECEIVING, LineState.BUSY]


def test_busy_is_final():
    reader = make_reader(["Cannot connect: line [14] is busy\r\n", "bjw-can-720dt-2 login: ", OSError()])
    assert reads(reader, 3) == [LineState.BUSY] * 3
    reader.wrote()
    assert reader.read() is LineState.BUSY


def test_boot_output_while_arriving_and_quiet():
    reader = make_reader(["U-Boot 2019.04\r\n", "Hit any key to stop autoboot:  3 "])
    assert reads(reader, 2) == [LineState.RECEIVING, LineState.BOOT]
    assert settle(reader) is LineState.BOOT


def test_login_prompt_after_boot_output():
    reader = make_reader(["GNU GRUB  version 2.06\r\n", "Loading Linux 6.1.0 ...\r\n", "\r\nsonic login: "])
    assert reads(reader, 3) == [LineState.BOOT] * 3
    assert settle(reader) is LineState.LOGIN


@pytest.mark.parametrize("text, state", [
    ("Password: ", LineState.PASSWORD),
    ("admin@sonic:~$ ", LineState.SHELL),
    ("root@bjw-can-7215-10:/home/admin# ", LineState.SHELL),
    ("Password: \r\n\r\nLogin incorrect\r\nsonic login: ", LineState.INCORRECT),
    ("Selection: ", LineState.MENU),
    ("Press RETURN to get started.", LineState.PRESS_RETURN),
    ("[  123.456] some kernel message\r\n", LineState.UNKNOWN),
])
def test_quiet_screen(text, state):
    reader = make_reader([text])
    assert settle(reader) is state


def test_wrote_starts_a_new_screen():
    reader = make_reader(["sonic login: "])
    assert settle(reader) is LineState.LOGIN
    reader.wrote()
    assert reader.state is LineState.WAITING
    assert reader.screen == ""
    # The prompt read before the write does not count as the answer to it.
    assert reads(reader, 3) == [LineState.WAITING] * 3


def test_answer_to_a_write():
    queue = collections.deque(["sonic login: "])
    reader = ConsoleReader(lambda: queue.popleft() if queue else "")
    assert settle(reader) is LineState.LOGIN
    reader.wrote()
    queue.append("admin\r\nPassword: ")
    assert settle(reader) is LineState.PASSWORD


def test_silent_line(clock):
    reader = make_reader([], silent_s=5.0)
    states = []
    while clock.now < 5.0:
        states.append(reader.read())
    assert set(states) == {LineState.WAITING}
    assert reader.read() is LineState.SILENT


def test_quiet_after_output_is_not_silent():
    reader = make_reader(["[  123.456] some kernel message\r\n"], silent_s=1.0)
    assert settle(reader) is LineState.UNKNOWN
    assert reads(reader, 50)[-1] is LineState.UNKNOWN


def test_closed_when_read_raises():
    reader = make_reader([BANNER, OSError("Socket is closed")])
    assert reads(reader, 3) == [LineState.RECEIVING, LineState.CLOSED, LineState.CLOSED]


def test_closed_when_is_closed_says_so():
    closed = []
    reader = make_reader([BANNER], is_closed=lambda: bool(closed))
    assert reader.read() is LineState.RECEIVING
    closed.append(True)
    assert reader.read() is LineState.CLOSED
