"""
Host half of netbinds_failed.yaml: check the ids in the driver's bind events.

One process binds MAIN_PORT from its main thread and THREAD_PORT from a second
thread, so both events must carry the same process id, and only the second one's
thread id may differ from it.
"""

import socket
from os.path import join

from penguin import Plugin, plugins

MAIN_PORT = 8411
THREAD_PORT = 8418


class NetbindsTgidTest(Plugin):
    def __init__(self) -> None:
        self.outdir = self.get_arg("outdir")
        self.ids = {}
        plugins.subscribe(plugins.Events, "igloo_ipv4_bind", self.on_bind)

    def on_bind(self, cpu, port_ids: str, is_stream: bool) -> None:
        # "port:pid:tgid", or "port:pid" from a driver that has no tgid.
        port, *ids = (int(f) for f in port_ids.split(":"))
        port &= 0xFFFF
        if self.panda.endianness == "little":
            port = socket.ntohs(port)
        if port in (MAIN_PORT, THREAD_PORT):
            self.ids.setdefault(port, ids)
        if port == THREAD_PORT:
            main, thread = self.ids.get(MAIN_PORT), self.ids[THREAD_PORT]
            ok = (main is not None and len(main) == len(thread) == 2
                  and main[0] == main[1] == thread[1] != thread[0])
            with open(join(self.outdir, "netbinds_tgid_test.txt"), "w") as f:
                f.write(f"tgid {'ok' if ok else 'WRONG'}: main {main}, thread {thread}\n")
