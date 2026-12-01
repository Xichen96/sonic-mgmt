"""
Recognises what a DUT console line shows, one read at a time.

The caller calls read(), looks at state, acts on it (for example writes the username at a login
prompt), calls wrote() after each write, and reads again. The reader never writes to the line.

The screen is what the line has shown since the last write, so a prompt is read as the answer to
what was just typed. Console server notices and boot output are recognised in every read,
wherever they appear.
"""
import enum
import re
import time

# How long the line must be quiet before the end of the screen is read as a prompt, so that a
# prompt split across reads is not acted on half-read.
SETTLE_S = 0.5
# How long the line must show nothing after the last write (or the start) to count as silent.
SILENT_S = 5.0
# How long read() waits when there is nothing to read.
READ_INTERVAL_S = 0.2
# Notices and boot output are matched in each read together with this much of the text before
# it, so that text split across reads is still recognised.
OVERLAP_CHARS = 256
# How much of the end of the screen is kept; prompts are matched at its end.
SCREEN_KEEP_CHARS = 65536


class LineState(enum.Enum):
    WAITING = "waiting"            # nothing read since the last write (or the start), not yet silent
    RECEIVING = "receiving"        # text is still arriving
    BUSY = "busy"                  # the console server refused the session: someone holds the line
    CLOSED = "closed"              # the session ended
    BOOT = "boot"                  # bootloader or boot output: a key now could stop the boot
    LOGIN = "login"                # login prompt
    PASSWORD = "password"          # password prompt
    INCORRECT = "incorrect"        # the last login was refused, and the login prompt is back
    SHELL = "shell"                # SONiC shell prompt
    MENU = "menu"                  # console server menu, waiting for a selection
    PRESS_RETURN = "press_return"  # "Press RETURN to get started"
    SILENT = "silent"              # nothing read for silent_s since the last write (or the start)
    UNKNOWN = "unknown"            # quiet, showing none of the above


# A console server's answer when someone else holds the line.
BUSY_RE = re.compile(r"Port is in use\. Closing connection|Cannot connect: line \[\d+\] is busy|Sorry, port is busy!")
# A console server's notice that the session is now on the DUT line.
LINE_CONNECTED_RE = re.compile(r"Successful connection to line \[\d+\]|You are now master for the port")
# Bootloader and boot output on SONiC platforms: Arista Aboot, GRUB, U-Boot, ONIE, kernel loading.
BOOT_RE = re.compile(
    r"Press\s+Control[-\s]?C\s+now|"
    r"Aboot#|"
    r"GNU\s+GRUB|grub\s*>|grub\s+rescue\s*>|"
    r"Hit\s+any\s+key\s+to\s+stop\s+autoboot|"
    r"autoboot\s+in\b|stop\s+autoboot|"
    r"ONIE:|"
    r"^\s*Booting\b|"
    r"^\s*Loading\s+(?:Linux|initrd|initial\s+ramdisk|kernel|vmlinuz)",
    flags=re.I | re.M,
)
_LOGIN_PROMPT = r"(?:login|username|user name|user):\s*$"
# Prompts, matched at the end of the screen once the line is quiet; the first match wins.
PROMPTS = (
    (LineState.INCORRECT, re.compile(r"incorrect[\s\S]*" + _LOGIN_PROMPT, re.I)),
    (LineState.LOGIN, re.compile(_LOGIN_PROMPT, re.I)),
    (LineState.PASSWORD, re.compile(r"password:\s*$", re.I)),
    (LineState.SHELL, re.compile(r"[\w.-]+@[\w.-]+:[^\r\n]*[$#]\s*$")),
    (LineState.MENU, re.compile(r"Selection:\s*$")),
    (LineState.PRESS_RETURN, re.compile(r"Press RETURN to get started\W*$", re.I)),
)
# States that end the session: once in one, the reader stays in it.
FINAL_STATES = (LineState.BUSY, LineState.CLOSED)


class ConsoleReader(object):
    """
    read: the connection's read function; returns what arrived since the last call, "" if
        nothing, and raises EOFError or OSError once the session has ended.
    is_closed: optional; returns True once the session has ended, for connections whose read
        returns "" then instead of raising.
    """

    def __init__(self, read, is_closed=None, settle_s=SETTLE_S, silent_s=SILENT_S,
                 interval_s=READ_INTERVAL_S):
        self._read = read
        self._is_closed = is_closed
        self._settle_s = settle_s
        self._silent_s = silent_s
        self._interval_s = interval_s
        self.state = LineState.WAITING
        # True once the console server has said the session is on the DUT line.
        self.connected = False
        self.screen = ""
        self._tail = ""
        self._boot_seen = False
        self._output_since_write = False
        self._last_write = time.monotonic()
        self._last_output = None

    def read(self):
        """Read once, update state from what the line shows now, and return the state."""
        if self.state in FINAL_STATES:
            return self.state
        try:
            chunk = self._read()
        except (EOFError, OSError):
            self.state = LineState.CLOSED
            return self.state
        now = time.monotonic()
        if chunk:
            window = self._tail + chunk
            self._tail = window[-OVERLAP_CHARS:]
            self.screen = (self.screen + chunk)[-SCREEN_KEEP_CHARS:]
            self._output_since_write = True
            self._last_output = now
            if LINE_CONNECTED_RE.search(window):
                self.connected = True
            if BUSY_RE.search(window):
                self.state = LineState.BUSY
                return self.state
            if BOOT_RE.search(window):
                self._boot_seen = True
            self.state = LineState.BOOT if self._boot_seen else LineState.RECEIVING
            return self.state
        if self._is_closed is not None and self._is_closed():
            self.state = LineState.CLOSED
            return self.state
        if not self._output_since_write:
            if now - self._last_write >= self._silent_s:
                self.state = LineState.SILENT
        elif now - self._last_output >= self._settle_s:
            self.state = self._quiet_state()
        time.sleep(self._interval_s)
        return self.state

    def wrote(self):
        """Call after every write to the line: what it shows next is the answer to that write."""
        self.screen = ""
        self._boot_seen = False
        self._output_since_write = False
        self._last_write = time.monotonic()
        if self.state not in FINAL_STATES:
            self.state = LineState.WAITING

    def _quiet_state(self):
        end = self.screen[-OVERLAP_CHARS:]
        for state, pattern in PROMPTS:
            if pattern.search(end):
                return state
        return LineState.BOOT if self._boot_seen else LineState.UNKNOWN
