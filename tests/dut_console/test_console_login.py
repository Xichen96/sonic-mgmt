import logging
import re

import pytest

from tests.common.connections.console_host import ConsoleHost
from tests.common.helpers.assertions import pytest_assert
from tests.common.utilities import wait_until

pytestmark = [
    pytest.mark.topology("any"),
    pytest.mark.disable_loganalyzer,
]

logger = logging.getLogger(__name__)

LOGIN_TIMEOUT_S = 10
# The first try and one retry.
LOGIN_TRIES = 2
# How long agetty may take to come back on the console tty after a logout.
LOGOUT_WAIT_S = 15
MARKER = "dut-console-ok"
CTRL_C = b"\x03"


def console_tty(duthost):
    """The DUT's serial console tty: the last serial console= on the kernel command line."""
    cmdline = duthost.command("cat /proc/cmdline")["stdout"]
    ttys = re.findall(r"\bconsole=((?:tty[A-Za-z]+|hvc)\d+)", cmdline)
    pytest_assert(ttys, "No serial console on the kernel command line: {}".format(cmdline))
    return ttys[-1]


def at_login_prompt(duthost, tty):
    """True if only agetty runs on the console tty: no one is logged in or logging in on the line."""
    processes = duthost.command("ps -o comm= -t {}".format(tty), module_ignore_errors=True)["stdout"].split()
    logger.info("Processes on %s: %s", tty, processes)
    return processes == ["agetty"]


def login(args, console_writes):
    """Log in with ConsoleHost. Returns the connection and the writes of the try that logged in."""
    for attempt in range(1, LOGIN_TRIES + 1):
        console_writes.start()
        conn = ConsoleHost(timeout_s=LOGIN_TIMEOUT_S, wait_for_boot=False, **args)
        if conn is not None:
            logger.info("Logged in on try %d of %d", attempt, LOGIN_TRIES)
            return conn, console_writes.get()
        logger.warning("Login try %d of %d did not finish within %d s", attempt, LOGIN_TRIES, LOGIN_TIMEOUT_S)
    pytest.fail("ConsoleHost did not log in within {} s in {} tries".format(LOGIN_TIMEOUT_S, LOGIN_TRIES))


def redact(writes, args):
    passwords = [p.encode() for p in args["sonic_password"] + args["console_password"]]
    return [b"<password>" if data.strip(b"\r\n") in passwords else data for data in writes]


def check_login_writes(writes, args):
    """
    Before the username, at most one bare return; no Ctrl-C and no exit anywhere: a line at the
    login prompt needs no recovery.
    """
    username = args["sonic_username"].encode()
    sent = [i for i, data in enumerate(writes) if data.startswith(username)]
    pytest_assert(sent, "The login never sent the username: {}".format(redact(writes, args)))
    early = writes[:sent[0]]
    # A CRLF is one return.
    returns = sum(len(data.replace(b"\r\n", b"\n")) for data in early if data and not data.strip(b"\r\n"))
    pytest_assert(returns <= 1, "{} bare returns before the username: {}".format(returns, redact(early, args)))
    pytest_assert(not any(CTRL_C in data or data.startswith(b"exit") for data in writes),
                  "The login recovered a line that was at the login prompt: {}".format(redact(writes, args)))


def test_console_login_sonic(duthosts, enum_rand_one_per_hwsku_hostname, console_host_args, console_writes):
    """
    Baseline: the DUT is up, not booting, and its console line is at the login prompt.
    ConsoleHost(timeout_s=LOGIN_TIMEOUT_S, wait_for_boot=False) logs in, with one retry allowed,
    and runs a command. Before the username it writes at most one bare return, and it never writes
    Ctrl-C or exit. A graceful disconnect logs out, and a second round proves the line was freed.
    The line's state is read on the DUT, from the processes on its console tty, so the test never
    touches the line itself.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    args = console_host_args
    tty = console_tty(duthost)
    pytest_assert(at_login_prompt(duthost, tty),
                  "Precondition: someone is logged in or logging in on {} before the test".format(tty))

    for round_num in (1, 2):
        logger.info("Round %d: log in, run a command and disconnect", round_num)
        conn, writes = login(args, console_writes)
        try:
            output = conn.send_command("echo " + MARKER)
        finally:
            conn.disconnect()
        pytest_assert(MARKER in output, "Round {}: the command's output did not come back: {!r}".format(
            round_num, output))
        check_login_writes(writes, args)
        pytest_assert(wait_until(LOGOUT_WAIT_S, 1, 0, at_login_prompt, duthost, tty),
                      "Round {}: the disconnect did not log out of {}".format(round_num, tty))
