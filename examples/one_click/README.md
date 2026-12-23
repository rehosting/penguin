# One click, everything it caused

Boots a public OpenWrt release in Penguin, sends its web interface one request
that changes a setting, and writes one HTML page that shows everything inside
the router that can be traced to that request: the processes, the messages
between them, the files with a before/after diff, and the kernel changes.

```sh
./run.sh            # needs docker, curl, python3 and `penguin` in PATH
```

It takes about eight minutes and writes `work/index.html`. The page loads nothing
from the network. `PENGUIN` and `PENGUIN_IMAGE` pick another wrapper or image;
it was written against `rehosting/penguin:v3.1.68`.

| Scenario | Request |
|---|---|
| Nothing | none, for comparison |
| Open TCP port 8443 | add a firewall rule and apply it |
| Rename the router | set the hostname and apply it |
| Fail to log in | wrong user name and password |

## Files

- `patches/50-one-click.yaml`: turns on the database, system call and process
  plugins, and turns off the root shell and library injection.
- `plugins.d/one_click.py`: sends the requests. It also records what the
  database plugins do not: the bytes sent through sockets and pipes, and file
  contents before and after.
- `report.py`: follows the cause through the recording (the rules are at the top
  of the file) and fills in `page.html`. Run it alone to rebuild the page:
  `python3 report.py work/projects/openwrt/results/latest -o index.html`

## Limits

- One kind of link is inferred, not recorded: a program acting from its own
  timer. The page marks every such link and shows the evidence.
- Causes that pass through a file, or through a notice from the kernel, are not
  followed.
- The plugin hooks the system calls of newer architectures such as arm64
  (`openat`, not `open`). `report.py` reads OpenWrt's message bus (ubus) and
  netlink on little-endian guests. Other firmware needs its own requests in
  `scenarios()`.
