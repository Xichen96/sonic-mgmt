import ast
import copy
import logging

import pytest

from tests.common.connections.base_console_conn import CONSOLE_CONSERVER
from tests.common.utilities import update_console_creds

# netmiko logs each write to the line at DEBUG as "write_channel: <bytes>". The SSH and telnet
# consoles write through netmiko; conserver does not, so its writes cannot be seen.
WRITE_LOGGER = "netmiko"
WRITE_PREFIX = "write_channel: "


@pytest.fixture
def console_host_args(duthosts, enum_rand_one_per_hwsku_hostname, conn_graph_facts, creds):
    """
    ConsoleHost() arguments for the DUT's console line, from the inventory and nothing else: no
    console port clear and no DUT password lookup, so a test sees ConsoleHost's own behaviour.
    Covers the SSH and telnet consoles. The inventory may also have conserver lines, which are
    skipped as their writes cannot be seen; linecard consoles are not in the inventory.
    """
    duthost = duthosts[enum_rand_one_per_hwsku_hostname]
    hostname = duthost.hostname
    info = conn_graph_facts.get("device_console_info", {}).get(hostname, {})
    link = conn_graph_facts.get("device_console_link", {}).get(hostname, {}).get("ConsolePort")
    if "ManagementIp" not in info or not link:
        pytest.skip("{} has no console line in the inventory".format(hostname))
    console_type = "console_" + link["type"]
    if console_type == CONSOLE_CONSERVER:
        pytest.skip("{} has a conserver console line, whose writes cannot be seen".format(hostname))
    creds = copy.deepcopy(creds)
    update_console_creds(creds, info.get("AuthType", ""))
    console_password = creds["console_password"][console_type]
    dut_passwords = [creds["sonicadmin_password"]] + creds.get("ansible_altpasswords", [])
    return dict(
        console_type=console_type,
        console_host=info["ManagementIp"].split("/")[0],
        console_port=link["peerport"],
        console_username=link.get("proxy") or creds["console_user"][console_type],
        console_password=console_password if isinstance(console_password, list) else [console_password],
        console_device=link["peerdevice"],
        console_direct_ssh_port=link.get("direct_ssh_port"),
        sonic_username=creds["sonicadmin_user"],
        sonic_password=[p for p in dut_passwords if p],
    )


class ConsoleWrites(object):
    """The writes netmiko logged since start(), in order, as bytes."""

    def __init__(self, caplog):
        self._caplog = caplog
        caplog.set_level(logging.DEBUG, logger=WRITE_LOGGER)

    def start(self):
        self._caplog.clear()

    def get(self):
        writes = []
        for record in self._caplog.records:
            message = record.getMessage()
            if record.name.startswith(WRITE_LOGGER) and message.startswith(WRITE_PREFIX):
                writes.append(ast.literal_eval(message[len(WRITE_PREFIX):]))
        return writes


@pytest.fixture
def console_writes(caplog):
    """Collects the writes the SSH and telnet consoles make to the DUT line; see ConsoleWrites."""
    return ConsoleWrites(caplog)
