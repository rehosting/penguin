# `penguin compose` — Multi-Device Firmware Rehosting

`penguin compose` runs multiple firmware guests in parallel and wires them
together over a shared L2 broadcast domain. Each device runs as its own
PANDA-QEMU guest with its own project config; the only thing compose adds is
the virtual network glue.

The networking backend is QEMU's `socket,mcast=...` netdev. No tap devices,
no Linux bridge, no `CAP_NET_ADMIN` — everything works inside an ordinary
unprivileged container.

## Invocation

### 1. Create a compose project

Pass two or more device project directories. Compose generates a fresh
compose project:

```sh
./penguin compose init ./projects/fw1 ./projects/fw2
./penguin compose init ./projects/fw1 ./projects/fw2 ./projects/fw3
./penguin compose init --name three_node ./projects/fw1 ./projects/fw2 ./projects/fw3
```

The scaffolded directory is placed alongside the device projects' parent —
if the device projects live in `./projects/`, compose writes the new
project under `./compose_projects/<name>/`. The default `<name>` is the
device basenames joined with `_` (so `fw1` + `fw2` → `fw1_fw2`); pass
`--name` to override. Names must match `[A-Za-z0-9._-]+` and be at most
64 characters. If the default join would exceed the cap (many devices or
long basenames), `init` refuses and asks for an explicit `--name`.

Each device is attached to a single `lan` network (`192.168.1.0/24`) on
`eth0`, with IPs assigned in argument order: the first project gets
`192.168.1.1`, the second `192.168.1.2`, and so on.

If the target directory already exists, `compose init` refuses rather than
overwriting. To re-run an existing setup, pass it to `compose run`; to
scaffold a separate copy with the same device set, use `--name`.

After `init`, inspect or edit the generated `compose.yaml` if you need
different IPs, interfaces, networks, or config overrides.

### 2. Run a compose project

Pass a directory containing a `compose.yaml`, or the YAML file directly:

```sh
./penguin compose run ./compose_projects/my_setup
./penguin compose run ./compose_projects/my_setup/compose.yaml
```

Results land in `<compose-dir>/results/<N>/`, with `results/latest` updated
to point at the most recent numbered run.

A stop with `ctrl + c`, `penguin down` or a SIGTERM stops every device
gracefully, as for `penguin run`, and compose then exits with status 130
(`ctrl + c`) or 143 (SIGTERM). It does the same when a stop signal was sent
to one device's emulation process directly. Otherwise it exits 0.

### Shortcut: scaffold and run

For quick smoke runs, pass two or more device project directories directly
to `compose`. This is equivalent to `compose init` followed immediately by
`compose run`:

```sh
./penguin compose ./projects/fw1 ./projects/fw2
./penguin compose ./projects/fw1 ./projects/fw2 ./projects/fw3
```

Re-running the shortcut with the same arguments produces a different
timestamp, so the second invocation creates a new scaffolded directory
rather than overwriting the first. To re-run an already-scaffolded setup
(and keep its IP assignments and numbered results history), use
`penguin compose run` against that directory.

## YAML schema

```yaml
version: 1

networks:
  lan:
    subnet: 192.168.1.0/24       # optional; addresses are checked against it

devices:
  server:
    project: ./projects/fw1      # path to a penguin project (required)
    networks:
      lan:
        iface: eth0              # guest interface name (required)
        ip: 192.168.1.1/24       # optional: static IP via startup script
        mac: "52:54:00:aa:01:01" # optional: auto-generated if omitted
    config_overrides:            # optional: a patch for this device
      core:
        guest_cmd_timeout: 120

  client:
    project: ./projects/fw2
    networks:
      lan:
        iface: eth0
        ip: 192.168.1.2/24

output:
  base_dir: ./results            # optional; default ./results next to compose.yaml
```

Mistakes stop the run before any device starts, with a message that names the
device and the key: an unknown key, an address or MAC that is not valid or
that two devices of a network share, one `iface` or `mac` for two networks of
a device, or an `ip` outside the network's `subnet`.

Field notes:

- **`project`** — path to a device project directory containing `config.yaml`,
  resolved relative to `compose.yaml`.
- **`config`** — optional: a config file to use instead of the project's
  `config.yaml`. Give an absolute path; a relative one is looked up from the
  current directory.
- **`iface`** — the Linux interface name the guest is expected to use for
  this attachment. Penguin gives the compose-generated NIC this name before
  the firmware starts. If another QEMU NIC would have the name (for example
  the `core.network` one), that NIC moves to a free name. Names of interfaces
  that firmware creates itself (`br0`, `bond0`, `vlan1`, `eth0.100`) are left
  to the firmware. The order in which a device lists its networks does not
  matter, and the firmware may rename the interface later.
- **`ip`** — if set, `/igloo/init.d/zz_compose_net` brings the interface up
  and adds this address before the firmware starts. The script finds the
  interface by its MAC, so the address never goes to one that is not on this
  network. If no interface has the MAC (the guest kernel has no driver for the
  NIC, for example), it prints `[IGLOO COMPOSE] ERROR` on the console, and
  `interfaces.yaml` in the device's results lists the problem.
  The address needs its prefix length (`192.168.1.1/24`).
- **`mac`** — put it in quotes: YAML reads some MACs as a number. If omitted, a stable locally-administered MAC is derived
  from `(compose path, device name, network name)`. `instance.yaml` in the
  results records the MAC each NIC has.
- **`config_overrides`** — a patch for this device, applied after the
  network's patch and merged by the same rules as any patch. An option that
  patches add to keeps what was there: `core.extra_qemu_args` here does not
  remove the device's networks. The project's own `patch_*.yaml` and
  `patches/*.yaml` files, which Penguin finds by itself, are applied later.
- **`output.base_dir`** — base directory for numbered runs, resolved
  relative to `compose.yaml`.

The authoritative schema lives in `src/penguin/compose.py` (`load_compose`,
`DeviceConfig`, `NetworkSpec`, `DeviceNetAttachment`).

## Output layout

```
<compose-project>/
  compose.yaml
  results/
    latest -> ./0
    0/
      compose.yaml                  # copy of the input for reproducibility
      compose_summary.yaml          # per-device scores and errors
      server/                       # runner's output dir for this device
        console.log
        netbinds.csv
        summary.json                # per-device machine-readable run digest
        ...
      client/
        console.log
        ...
      .compose/
        server/
          derived_config.yaml       # device config + injected compose patch
          patch_compose_net.yaml    # auto-generated net patch
          patch_config_overrides.yaml  # the device's config_overrides, if any
          instance.yaml             # planned metadata (endpoints, networks)
          runtime.yaml              # actual runtime metadata from the runner
          qemu_stdout.txt
          qemu_stderr.txt
        client/
          ...
```

Per-device analysis output (`console.log`, `netbinds.csv`, `health_final.yaml`,
etc.) sits directly under `<device_name>/`, exactly as a single-device
`penguin run` would write it. Compose-specific bookkeeping (derived
configs, generated patches, QEMU stdio, runtime metadata) is tucked under
`.compose/<device_name>/` so it doesn't clutter the analysis tree.

`compose_summary.yaml` aggregates each device's score dict and any
top-level error from its run.

## Inspecting a running compose session

`penguin utils list` prints a table of the devices in a compose run. With
no `--dir`, it searches the current directory for a `results/latest` (or
numbered run) layout.

```
$ penguin utils list
DEVICE    STATUS   PID    SHELL  CID  NETWORKS         OUTPUT
device_a  running  12345  20000  16   lan(192.168.1.2) results/latest/device_a
device_b  running  12346  20100  17   lan(192.168.1.3) results/latest/device_b
```

Columns are: device name, runner status, runner PID, per-device telnet port
on the docker container, vsock CID for `guest_cmd`, attached networks with
the assigned guest IP, and the device's output directory. When devices are
running, the command also prints ready-to-paste telnet and
`penguin utils guest-cmd` lines.

If `core.core_shell` is enabled, each device exposes a root shell on its
telnet port. From the docker host:

```
telnet 192.168.0.2 20000
```

or, from inside the penguin container:

```
docker exec -it <container-name> telnet localhost 20000
```

Endpoint allocation is controlled by three env vars (read at compose-start
time):

| Var                                | Default | Effect                              |
|------------------------------------|---------|-------------------------------------|
| `PENGUIN_COMPOSE_TELNET_BASE`      | `20000` | Telnet port for the first device.   |
| `PENGUIN_COMPOSE_TELNET_BLOCK_SIZE`| `100`   | Port stride between devices.        |
| `PENGUIN_COMPOSE_VSOCK_CID_BASE`   | `16`    | vsock CID for the first device.     |

Bump these when running multiple compose sessions on the same host (so
their port/CID blocks don't collide) or when the default block runs into
the 65535 cap with very large device counts.

The source-of-truth files behind `penguin utils list` are
`.compose/<device>/instance.yaml` (planned endpoints + networks, written
before the runner starts) and `.compose/<device>/runtime.yaml` (actual
PID, status, and endpoints from the runner). If a session crashes, those
two files plus `qemu_stdout.txt` / `qemu_stderr.txt` next to them are the
right place to start.

## How it works

Each entry under `networks:` is assigned a UDP multicast port, and every
device attached to that network gets matching QEMU args injected via
`core.extra_qemu_args`:

```
-netdev socket,id=compose.0,mcast=<group>:<port>,localaddr=127.0.0.1
-device virtio-net-pci,netdev=compose.0,id=compose.0.eth0,mac=<mac>
```

All QEMU processes that join the same `mcast=<group>:<port>` share one L2
broadcast domain — ARP, DHCP, and link-local discovery all work because
QEMU just wraps raw Ethernet frames in UDP. Penguin names the injected NIC
after `iface`, and the compose-generated `/igloo/init.d/zz_compose_net`
script finds it by its MAC, brings it up and assigns the static IP. The multicast plumbing is
internal to the QEMU processes; the host does not need any privileges or
network configuration.

The frames stay on the loopback interface of the Penguin container, so other
containers cannot see or send them, whatever `--subnet` is. Each session also
picks its own multicast group, which keeps sessions apart when they run in
one container or on the host's network. The group is in the log and in
`instance.yaml`.

## Caveats

- **No boot ordering.** All devices start in parallel. If a client probes
  a server's port before the server has bound it, the probe will fail —
  application-level retry is on you.
- **L2 only.** Compose provides a shared broadcast domain and (optionally)
  static IPs. There is no DHCP server, no default gateway, no NAT, and no
  routing between compose networks. Devices that need DHCP must serve it
  themselves from one of the guests.
- **Single container, shared host ports.** All compose devices run as
  parallel QEMU subprocesses inside one Penguin container. Plugins that
  expose host-facing ports (e.g. the VPN plugin) share that namespace, so
  fixed host-port mappings must not collide across devices.
- **Scaffolded directories refuse to overwrite.** `compose init` and the
  scaffold-and-run shortcut both fail if the target `compose_projects/<name>/`
  already exists. Use `compose run` against it to re-run, delete it to start
  fresh, or pass `--name` to scaffold a separate copy.
