# Penguin Plugins
The following penguin plugins are currently supported. Each is documented below.
* [Coverage](#coverage): Track block-level coverage of binaries
* [Env](#env): Track usage of boot arguments, environment variable accesses, and environment variable comparisons.
* [Health](#health): Track system health metrics including processes run.
* [IglooSettings](#igloosettings): Answer the guest kernel's setting queries (e.g. `random.mode`)
* [Interfaces](#interfaces): Track network interfaces referenced
* [KernelVersion](#kernelversion): Change output of uname syscall
* [Lifeguard](#lifeguard): Track and block signals
* [Mounts](#mounts): Track attempts to mount file systems
* [NVRAM2](#nvram2): Tracks accesses to NVRAM
* [Netbinds](#netbinds): Track network listening guest processes
* [Nmap](#nmap): Network scanning for guest applications that bind to TCP ports
* [Pseudofiles](#pseudofiles): Model and monitor interactions to devices in `/dev` `/proc` and `/sys`
* [Shell](#shell): Track behavior of shell scripts including lines executed
* [TaskReport](#taskreport): Record what every process was doing when the run ended
* [VPNguin](#vpnguin): Bridge network connections to networked guest processes
* [Zap](#zap): **Currently disabled** Network scanning of guest web applications

## Coverage
This plugin tracks the module and offset block level coverage of all binaries
in the system. These results are reported in `coverage.csv`.
The file `coverage_tree.csv` stores this information with parent/child
relationships to visualize as a tree. The file `coverage_transitions.csv`
records all context switches between processes.

## Crashes
The `crashes` plugin records fatal signal deliveries to guest processes
(userland crashes) in `crashes.yaml`. Each record includes the process name,
pid, signal number and name, the faulting program counter, the time (host
wall-clock seconds since emulation start) of the first occurrence, and a
`count` de-duplicating identical `(proc, signal, pc)` deliveries. By default
it records SIGSEGV, SIGBUS, SIGILL, SIGABRT, SIGFPE, and SIGSYS; the set is
configurable via the `signals` argument (use signal names — numbering is
resolved per guest architecture). The number of unique crash records is also
reported (negated) as the `crashes` score category. When the reporter is off,
or its file is unusable, that category is left out of the score.

A record is a signal *delivery*, not proof that the process died. `outcomes`
counts what the kernel does with the deliveries: `terminated` (default action),
`handled` (the process has a handler, so it may survive), `ignored`, or
`unknown` when that could not be read. `code` holds the first bytes at `pc` in
hex, or null when they could not be read. Deliveries that another plugin has already
dropped (`event.drop`, e.g. a SIGILL-bypass consumer) are not recorded.

## Env
The `env` plugin dynamically tracks linux environment variables accessed through
`/proc/cmdline` and calls to `getenv`. It also tracks accesses to `/proc/mtd`
as well as `/dev/mtdX` to identify accesses to u-boot environment variables.

If an env value is set to the magic string `DYNVALDYNVALDYNVAL` a dynamic analysis
to detect comparisons between this magic string and any other string will be enabled.
The results of this analysis will be stored in `env_cmp.txt`

In a config file, a user may add key-value pairs into the `env` filed to set new
values into the linux environment. Note that a number of required internal variables
(e.g., `root=/dev/vda`) will added to the system's arguments _after_ any arguments you specify here.

## Health
The `health` plugin tracks the system health over time. `health.csv` tracks counts
of various behaviors of interest over time while `health_final.yaml` just reports
these values at the end of execution.

The plugin also creates `health_procs.txt` as a sorted list of processes run and
`health_procs_with_args.txt` as a sorted list of processes with their arguments.

## HookLogger
"Easy mode" instrumentation: register uprobes and syscall hooks from
printf-style action strings (`sys_read(%fd, %s:out, %d) = %d`) instead of
writing callbacks. Drive it from the `breakpoint` CLI (over the RemoteCtrl
plugin's socket) or the Python API. The grammar, format specifiers and filters
are in [hooklogger.md](hooklogger.md).

## IglooSettings
Answers setting queries from the guest kernel (the igloobase
`IGLOO_HYP_GET_SETTING` hypercall), so a rehosting knob that lives in the
kernel is set from the project's YAML. Keys nest in YAML and flatten to the
dotted names the kernel asks for. A key that the plugin does not know is a
config error; a key the kernel asks for that the plugin does not know is
logged as an error. `igloo_settings.yaml` in the results records the
configured values and every query the kernel made.

The first setting is `random.mode`:
- `off`: stock kernel behaviour.
- `unblock` (the default for new projects): waits for the kernel's random
  number generator to be seeded stop waiting, so blocking `getrandom()`,
  `/dev/random` reads and `poll()` on `/dev/random` cannot hang the guest.
  On 6.13 the kernel still makes its own one jitter-seeding attempt first
  (as a `/dev/urandom` read does). `entropy_avail` and `RNDGETENTCNT` report
  a full pool. Output comes from the kernel's CRNG, which may not be seeded
  yet: it differs between runs but is not guaranteed unpredictable. On 6.13,
  in-kernel waiters such as `get_random_bytes_wait()` stop waiting too.
- `deterministic`: as `unblock`, and reads of `/dev/random`, `/dev/urandom`
  and `getrandom()` are served from a fixed keystream instead. The keystream
  is the same every boot, but all readers share it, so which process gets
  which bytes depends on the order of reads, and that varies with emulation
  timing and with more than one CPU. Do not rely on a given key or token
  repeating across runs. `AT_RANDOM` (stack canaries), ASLR, `boot_id` and
  `uuid`, and all in-kernel random output (ports, hash seeds) stay random.

Mode values are checked when the plugin loads: anything other than the three
names (or 0, 1, 2) is a config error. An unquoted `off` is fine; `on`/`yes`
are rejected. If the kernel never asks for a configured setting, a warning at
the end of the run says so: the kernel predates the settings op and the
setting did nothing.

```yaml
plugins:
  igloo_settings:
    settings:
      random:
        mode: unblock
```

Projects created before this default existed do not have the plugin; add the
block above by hand. Without the plugin the kernel's query goes unanswered; it
asks a few times, then keeps `off` for the rest of the boot. Kernels without
the igloobase settings op never query the plugin, so it does nothing there.

## Interfaces
Track network interfaces referenced in executed commands. Results are
reported in `iface.log`.

## KernelVersion
Change output of uname syscall.
Config Options:
- `sysname`: changes operating system name
- `nodename`: changtes network node hostname
- `release`: changes the kernel release
- `kversion`: changes the kernel version
- `machine`: changes the machine hardware name
- `domainname`: changes NIS or YP domain name

## Lifeguard
Track and block signals sent between processes. Results are stored in
`lifeguard.csv`.

Lifeguard suppresses configured signals sent through supported signal-send
syscalls by skipping the syscall before the kernel sends the signal. Supported
syscalls are defined in one table in the plugin and resolved through the syscall
prototype argument helpers supplied by the driver, falling back to fixed indexes
only if the prototype names are unavailable. It also consumes `signal_monitor`
for configured signals other than `SIGKILL` and `SIGSTOP`, allowing delivery
paths to be observed and dropped when the driver hook is effective.

Delivery-time drops are not equivalent to preventing a signal from being sent.
The driver hooks the kernel dequeue path, so it can drop catchable signal
deliveries after the kernel has selected a target. Default-fatal signals that do
not have a userspace handler may start process or thread-group exit before that
dequeue path is reached. For process-preserving behavior, the preferred path is
still to block the sending syscall before the kernel applies signal semantics.
`SIGKILL` and `SIGSTOP` cannot be caught or ignored by Linux processes, so
Lifeguard treats them as syscall-only and only suppresses instances generated by
supported signal-send syscalls.

The syscall path covers the supported signal-send syscalls currently listed by
Lifeguard: `kill`, `tkill`, `tgkill`, `rt_sigqueueinfo`,
`rt_tgsigqueueinfo`, and `pidfd_send_signal`. Signals sent by other kernel paths
or unsupported syscalls may be visible through delivery monitoring when the
driver hooks them, but the syscall fallback will not prevent them before send
time.

Some signals also require guest state repair when dropped. For example, blindly
dropping synchronous fault signals such as `SIGILL`, `SIGSEGV`, `SIGBUS`,
`SIGFPE`, `SIGTRAP`, or `SIGSYS` can immediately re-enter the same faulting
instruction. Use a purpose-built `signal_monitor` consumer, such as
`sigill_bypass.py`, when the handler needs to advance the PC, emulate an
instruction, or otherwise repair guest state.

## Mounts
Track which file systems are mounted (or attempted to be mounted) at which paths.
Results stored in `mounts.csv`. Note this plugin will track some penguin-internal
initialization logic with mounts in the `/igloo` directory.

## NVRAM2
This plugin tracks accesses to keys and values stored in NVRAM. Results
are stored in `nvram.csv`

## Netbinds
This plugin detects and logs network binds by guest processes. The results
are logged into `netbinds.csv` and include a `time` column indicating how
many seconds after boot until the bind occurred, plus `state` and `closed_time`
columns describing each socket's final lifecycle state. The `pid` column is the
task that called `bind()`: for a daemon that binds from a worker thread this is
the thread id, not the process id. The `tgid` column holds the process id when
the guest driver reports it and is empty otherwise.

- `listening` — announced and still bound.
- `transient` — released within the announce window; not a working service.
- `closed` — listened, then released for good (`closed_time` set).
- `pending` — bound when the run ended but younger than the announce window;
  never confirmed, so not a working service either.

New binds are announced to downstream plugins (VPN, Nmap, FetchWeb) only after
an announce debounce (`announce_debounce_s`, default 2s), so short-lived binds
never trigger VPN bridging or scans. Both the announce and the close/flap
debounce windows use host wall-clock time, so the classification of a
very short-lived bind can vary with emulation speed. Every open/flap/
transient/close transition is appended to `netbind_events.csv`, and a
per-socket lifecycle summary is written to `netbinds_lifecycle.csv` at run end.

The socket lifecycle survives a VM snapshot/restore: the record is bundled with
the snapshot and rebuilt on restore (a restored guest is already past its binds
and would otherwise vanish from `netbinds.csv`). Already-announced services are
rebuilt silently — downstream consumers replay their own state — while a service
still within its announce window at snapshot time is announced on restore.

## Nmap
This plugin runs nmap scans on all network-listening services.
It depends on the VPN plugin to establish network connections to guest services.
Logs are written to `nmap_{protocol}_{port}.log`

## Pseudofiles
This plugin tracks accesses and interactions with files in `/dev/` and `/proc/`.
In `pseudofiles_failures.yaml` details of failed interactions are reported,
ranked by impact (`crashing_callers` >> `distinct_callers` > `hits`), with the
observed calling processes and a suggested starting model per path that can be
pasted directly into the `pseudofiles` config section.

Users can add pseudofiles and configure models for reads, writes, and IOCTLs on
these files by adding entries into the `pseudofiles` config section. See the
[pseudofile model catalog](pseudofile_models.md) for every available model
(read/write/ioctl/poll/seek/mmap/open/release), copy-paste snippets, and how to
add custom models in Python via `@register_model`.

## Shell
This plugin tracks the behavior of shell scripts, capturing coverage in `shell_cov.csv`, environment variable values in `shell_env.csv` and a combined trace in `shell_cov_trace.csv`.

## TaskReport
When a run ends, `tasks.yaml` lists every guest task and what it was doing, to
answer "what is each process waiting for?". The host reads this from guest
memory while the guest is paused, so it also works when the guest kernel is
stuck. It adds about 0.6 seconds to the end of a run. New projects have the
`task_report` plugin on; add `task_report: {}` under `plugins` in older ones.

```yaml
incomplete: null        # or why the list is cut short
missing: {}             # fields this guest cannot give, and why
sample_seconds: 0.51    # time between the two samples
timer_ticks: 128        # kernel timer ticks in that time
scheduler_clock_seconds: 0.512  # how far the clock behind the CPU times moved
tasks:
- {name: httpd, pid: 80, tgid: 80, parent: 1, state: sleeping, cpu_ms: 0.0, cpu_total_ms: 31.2, syscall: accept, file: 'socket:[213] TCP'}
- {name: spin, pid: 97, tgid: 97, parent: 1, state: running, cpu_ms: 498.1, cpu_total_ms: 6120.4, on_cpu: true}
```

- `pid` is the thread's id and `tgid` its process. Threads get their own rows.
- `state` is `running` (or ready to run), `sleeping`, `uninterruptible`,
  `stopped`, `traced`, `idle`, `zombie` or `dead`.
- `cpu_ms` is the CPU time used between the two samples: a busy loop shows
  here. `cpu_total_ms` is the time since the task started. The kernel updates
  both on timer ticks and task switches. `cpu_ms` is null, with the reason
  under `missing`, when the guest stopped before the second sample or the
  kernel's scheduler clock stood still, so that CPU time was not counted.
  That happens on MIPS, where the clock is a 32-bit counter that wraps after 27
  seconds: on 64-bit 6.13 kernels, and on others when the host is so busy that
  the guest gets less than half of its timer ticks. `cpu_total_ms` is then too
  low.
- `on_cpu: true` marks a task that was on a CPU. Only a `timer_ticks` of 0 says
  something (reading the report can delay the guest's timer): if it is 0 and a
  task is on a CPU, the kernel has halted, or is stuck in that task with
  interrupts off. (An idle guest can also show 0 ticks, but then no task is on
  a CPU.)
- `syscall` is the system call the task is in, and `file` the file that call
  works on. They are known for x86_64 and for 32-bit ARM and MIPS. Calls that
  wait on several files (`poll`, `select`) show no `file`, and 32-bit programs
  on an x86_64 kernel show neither.
- `kernel: true` marks a kernel thread.

A plugin can write such a report at any time with
`plugins.task_report.write("name.yaml")`, from its own thread.

## VPNguin
This plugin detects network binds and configures a custom VPN to bridge
network connections to guest services. The mappings between guest
network services and what port the VPN exposes them on are listed
in `vpn_bridges.csv` For example, if the file contains:

```
procname,ipvn,domain,guest_ip,guest_port,host_port
lighttpd,ipv4,tcp,127.0.0.1,80,80
lighttpd,ipv4,tcp,192.168.0.1,80,48823
```

This means `lighttpd` started listening on port 80 on the loopback interface as well as another IP address.
To talk to the service as if you were connecting via loopback, you'd connect to the relevant `host_port`, here 80.
To talk to the service as if you were connecting via the other IP address, you'd connect to the other `host_port`, here 48823.
Note these are ports within your container, not on your host, so you must connect to the appropriate IP address to reach
the container.

The plugin also writes two convenience files in the results directory,
regenerated as bridges are established: `guest_ip` (the bare reachable IP, same
content as `ipaddr.txt`) and `endpoints.txt` (one
`proto host_ip:host_port -> guest_ip:guest_port (proc)` line per bridge).

#### The published port is not always the guest's port

`host_port` matches `guest_port` when it can, but the plugin has to move it when
that port is unavailable — already bound in the container, already claimed by an
earlier bind in this same run, or privileged (below 1024) when the process
cannot bind privileged ports. It then searches deterministically in strides of
1000: guest port 80 becomes 1080, or 2080 if 1080 is taken too, and so on.

So the same guest port can be published on different host ports in different
runs of the same container, without anything having changed in the config. That
is working as intended, but it means **nothing may hardcode a host port**. Read
it from `endpoints.txt` (or the `host_port` column of `netbinds.csv`), which is
the only source of truth for a given run. The run log also states the mapping
and the reason for it as each bind happens:

```
        lighttpd binds tcp 0.0.0.0:80    reach it at container foo:2080   80 is already in use
```

An explicit mapping is available when you need a fixed port: set
`plugins.vpn.IGLOO_VPN_PORT_MAPS` (or the `IGLOO_VPN_PORT_MAPS` environment
variable) to comma-separated `<proto>:<host_port>:<guest_ip>:<guest_port>`
rules, e.g. `tcp:8080:192.168.0.1:80`. A fixed mapping is never relocated: if
the host port is busy the run fails loudly instead.

### connect.sh

Every run also gets an executable `results/<n>/connect.sh`, generated by
penguin (not the VPN plugin) next to `runtime.yaml`. It is the one-glance "get
me into this device" helper and talks to the guest's **serial root shell**
through the container's localhost
(`docker exec <container> telnet localhost <port>`), so it does **not** depend
on the container's per-run IP address:

- `./connect.sh` — attach to the serial console.
- `./connect.sh <cmd...>` — run a command on the serial console, print its
  output, and exit with the command's own status. Waits up to
  `PENGUIN_CONNECT_TIMEOUT` seconds (default 15) for the guest to answer, and
  exits 1 with a diagnostic if it does not — so it is safe in a script:

  ```sh
  if ./connect.sh "test -f /var/run/httpd.pid"; then echo "httpd is up"; fi
  ```

It requires `core.root_shell: true` (there is no serial console otherwise) and
prints how to enable it when it is off.

## ZAP
**Currently disabled**
This plugin runs the [zap web application scanner](https://github.com/zaproxy/) to crawl and interact with guest
web applications listening on TCP port 80. Logs are written to `zap.log` and `zap_tcp_80.log`.
