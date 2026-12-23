# Pseudofile model catalog

Penguin emulates device files (`/dev`, `/proc`, `/sys`, `/proc/sys`) by
attaching **models** to them in the `pseudofiles` config section. Each node
configures one or more **domains** — `read`, `write`, `ioctl`, `poll`, and the
lifecycle/seek ops `lseek`, `mmap`, `open`, `release` — and each domain selects
a named model with `model:` plus that model's fields.

This page is the catalog: every built-in model, what it does, when to use it,
and a copy-paste snippet. The goal is that most devices can be modeled in YAML
alone — no Python. When you do need Python, see
[Custom models](#custom-models-register_model) below; the rest of the plugin
authoring surface is in [pyplugin_architecture.md](pyplugin_architecture.md).

The full field reference is auto-generated in
[schema_doc.md](schema_doc.md#pseudofiles); this page is the human/AI-facing
how-to. Everything here is backwards compatible: omitting a domain keeps the
default behavior.

```yaml
pseudofiles:
  /dev/example:
    read:  {model: const_buf, val: "hello\n"}
    write: {model: discard}
    ioctl:
      "*": {model: return_const, val: 0}
```

---

## Read models

| `model:` | Behavior | Use when |
|----------|----------|----------|
| `zero` | Reads return the byte `0`. | Stub a node that just needs to be non-empty. |
| `one`  | Reads return the byte `1`. | A flag/gpio that should read high. |
| `empty` | Immediate EOF. | A readable node that should look empty. |
| `const_buf` | Return a fixed buffer. | A node with fixed contents (version string, status). |
| `cycle` | Repeat a buffer forever (never EOF). | An endless stream (entropy-like, repeating pattern). |
| `const_map` | Sparse offset→value buffer of a given size. | A register/struct image with values at known offsets. |
| `const_map_file` | `const_map` persisted to a host file. | Same, but you want the rendered image on disk. |
| `from_file` | Serve bytes from a host file (path relative to the project directory unless absolute). A `/sys` node serves at most 4095 bytes. | Back the node with a real file you provide. |
| `stateful` | Read back whatever was last **written** to this node. | A read/write register or scratch node. |
| `sequence` | Return each entry of a list on successive reads. | "busy… busy… ready" status polling. |
| `from_plugin` | Call a plugin function. | Logic that can't be expressed declaratively. |
| `custom` | A model registered via `@register_model`. | Reusable Python model, selected by name. |
| `default` | Return `-EINVAL`. | Explicitly reject reads. |

```yaml
# Fixed contents
/proc/version_stub:
  read: {model: const_buf, val: "Linux 4.10\n"}

# Read-after-write register (pair stateful read + recording write)
/dev/scratch:
  read:  {model: stateful, initial: "0"}
  write: {model: default}

# Status that becomes ready after two polls, then stays ready
/proc/device_status:
  read: {model: sequence, vals: ["busy\n", "busy\n", "ready\n"]}
```

## Write models

| `model:` | Behavior | Use when |
|----------|----------|----------|
| `discard` | Accept and drop writes (returns count). | Writes you can safely ignore. |
| `default` | Record writes into an in-memory buffer. | Pair with `read: stateful` for a register. |
| `to_file` | Write to a host file (same path rule), at the guest's file position, or at the end if it opened the node with `O_APPEND` (`>>`). Every write to a `/sys` node is appended. The host file is never truncated, and a failed host write gives the guest `EIO`. | Capture what the guest writes for inspection. |
| `return_const` | Return a fixed value/errno from `write()`. | Force a specific write result (e.g. an errno). |
| `unhandled` | Return `-EINVAL`. | Explicitly reject writes. |
| `from_plugin` | Call a plugin function. | Custom write logic. |
| `custom` | A model registered via `@register_model`. | Reusable Python model. |

```yaml
/dev/logsink:
  write: {model: to_file, filename: "./results/latest/guest_writes.bin"}
```

## ioctl models

`ioctl` is a map from command number (or `"*"` for the wildcard) to a model.
A bare model (no command map) applies to every command.

| `model:` | Behavior | Use when |
|----------|----------|----------|
| `return_const` | Return a fixed value. | The driver just checks the return code. |
| `zero` | Return 0 (success). | Acknowledge any ioctl. |
| `write_data` | Write a constant buffer to the `arg` pointer, then return `val`. | An ioctl that fills a caller-supplied struct. |
| `unhandled` | Return `-ENOTTY`. | Explicitly reject an ioctl. |
| `from_plugin` | Call a plugin function. | Command-dependent logic. |

```yaml
/dev/widget:
  ioctl:
    0x1234: {model: write_data, data: "\x01\x00\x00\x00", val: 0}
    "*":    {model: return_const, val: 0}
```

`write_data` never writes more bytes than `data` has characters. For bytes above
`\x7f`, give a list of byte values: a string is encoded as UTF-8, which turns
each of those into two bytes (penguin warns).

```yaml
    0x1236: {model: write_data, data: [0x01, 0x80, 0xff, 0x00], val: 0}
```

## poll models

| `model:` | Behavior | Use when |
|----------|----------|----------|
| `always_ready` | Report readable+writable (legacy default for `/dev`). | Node is always ready. |
| `from_plugin` | Plugin returns a data-aware poll mask. | Readiness depends on state. |

## Other VFS operations

Beyond read/write/ioctl/poll you can model the rest of the `file_operations`
surface. Omit a domain to keep the kernel default. Most are plugin-driven; the
plugin function takes that op's native VFS arguments.

| domain | `model:` | Behavior |
|--------|----------|----------|
| `lseek` | `default` | Standard offset arithmetic against the node's size. |
| `lseek` | `unsupported` | Return `-ESPIPE` (pipe/stream-like node). |
| `lseek` | `from_plugin` | Plugin `lseek(ptregs, file, offset, whence)`. |
| `mmap` | `from_plugin` | Plugin `mmap(ptregs, file, vm_area_struct)`. |
| `open` | `from_plugin` | Fire a plugin function when the node is opened. |
| `release` | `from_plugin` | Fire a plugin function when the node is closed. |
| `compat_ioctl` | `same_as_ioctl` | Route 32-bit compat ioctls through the `ioctl` model. |
| `compat_ioctl` | `from_plugin` | Plugin `compat_ioctl(ptregs, file, cmd, arg)`. |
| `flush` | `from_plugin` | `/dev`-only. Plugin `flush(ptregs, file, owner)`. |
| `fsync` | `from_plugin` | `/dev`-only. Plugin `fsync(ptregs, file, start, end, datasync)`. |
| `fasync` | `from_plugin` | `/dev`-only. Plugin `fasync(ptregs, fd, file, on)`. |
| `lock` | `from_plugin` | `/dev`-only. Plugin `lock(ptregs, file, cmd, file_lock)`. |
| `read_iter` | `from_plugin` | Plugin `read_iter(ptregs, kiocb, iov_iter)`. |
| `write_iter` | `from_plugin` | Plugin `write_iter(ptregs, kiocb, iov_iter)`. |
| `get_unmapped_area` | `from_plugin` | Plugin `get_unmapped_area(ptregs, file, addr, len, pgoff, flags)`. |

> `flush`/`fsync`/`fasync`/`lock`/`write_iter` are character-device fops: valid
> only on `/dev` nodes. `lseek`/`mmap`/`open`/`release`/`compat_ioctl`/`read_iter`/
> `get_unmapped_area` are valid on `/dev` and `/proc` but not `/proc/sys`
> (sysctl) or `/sys` (sysfs), which only service reads/writes. Config validation
> **rejects** an op attached to a node whose filesystem can't service it.

```yaml
/dev/stream:
  read:  {model: sequence, vals: ["a", "b", "c"]}
  lseek: {model: unsupported}
  open:  {model: from_plugin, plugin: my_plugin, function: on_open}

/dev/widget64:
  ioctl: {"*": {model: return_const, val: 0}}
  compat_ioctl: {model: same_as_ioctl}   # 32-bit callers get the same handlers
```

### Models on `/sys`

`read` and `write` models work on `/sys` nodes, with these differences from
`/dev` and `/proc`:

- A guest read returns at most 4095 bytes; the rest of a longer buffer can't be
  read. The kernel asks the model once and serves the whole open file from that
  answer, so `sequence` moves on once per open (or rewind), however small the
  guest's `read()` calls are.
- Each write replaces the value: `stateful` then reads back only the last write,
  and `to_file` appends every write to the host file.
- `from_plugin` functions get `file=None` and always start at offset 0. An
  exception in the plugin reaches the guest as `EIO`.
- A node with no read model (or `default`) reads as empty instead of failing.
- `read: cycle` and any `poll` model are rejected when the config loads. An
  `ioctl` model is accepted but never called.

## MTD flash devices

MTD nodes (`/dev/mtdN`, `/proc/mtd`) are **not** modeled through `pseudofiles`
— they have a dedicated native subsystem with its own `plugins.mtd.devices`
config block (geometry, personality, backing). Legacy `pseudofiles: /dev/mtdN`
entries are auto-migrated into it, with only the `const_buf` and `zero` read
models. A `pseudofiles: /proc/mtd` entry is not used: the guest kernel generates
that file from the MTD devices. The kernel numbers the devices from 0 without
gaps, so a lone `/dev/mtd4` becomes `/dev/mtd0` (with a warning).

```yaml
plugins:
  mtd:
    devices:
      flash0:
        id: 0
        model: backing_file        # or 'zeros' (blank flash) / 'const_buf'
        backing_file: ./flash0.bin
        mode: rw                   # 'ro' for read-only
        personality:
          type: nor                # 'nand' or 'nor' (sets erase/write/oob defaults)
          erase_size: 64k
```

Models: `zeros` (RAM-backed blank flash), `const_buf` (in-RAM initial image),
`backing_file` (host file). For fully custom flash physics (read/write/erase),
register an `MtdDevice` subclass in Python via `plugins.mtd.register_mtd(dev)`.

`id` is optional: devices without one are numbered alphabetically by name into
the ids left free by those that declare one. The kernel then assigns
`/dev/mtdN` numbers as devices register, which need not match `id` — the guest
should find its node by name out of `/proc/mtd` rather than assuming an index.

### Personality defaults

`personality.type` selects a set of geometry defaults, and defaults to `nand`
when the block is absent. Individual fields override what the type implies:

| `type` | `erase_size` | `write_size` | `oob_size` | default `size` (model `zeros`) |
|--------|--------------|--------------|------------|--------------------------------|
| `nand` (default) | 128 KiB | 2048 | 64 | 256 MiB |
| `nor`  | 64 KiB | 1 | 0 | 16 MiB |

For `const_buf`, the size is the payload rounded up to a 128 KiB minimum. For
`backing_file` it is the size of the file.

> Note: the `devices:` block is currently a free-form mapping in the schema
> (not yet a typed/validated structure), so consult this section for field
> names. Geometry units accept suffixes (`k`/`m`/`g`).

---

## Provenance (discovered defaults)

Every model takes an optional `provenance:` tag. During `init`, the
`pseudofiles.dynamic` patch auto-generates **stub** models (`read: zero`,
`write: discard`, `ioctl "*": return_const 0`) for every discovered pseudofile
and tags them `provenance: default`. A tagged-default model reports its own
activity into `pseudofiles_failures.yaml` (events `default_read`,
`default_write`, `default_ioctl`, with captured write payloads and ioctl
commands), so a stub that is actively shaping guest behavior shows up as
"needs a real model" instead of silently succeeding with garbage.

`pseudofiles_defaults.yaml` counts **every** answer the guest got from a model
that Penguin chose, per path and op (and per ioctl command), with the first and
last time and some of the callers. It covers three `provenance` values:

- `default`: the stubs above.
- `expert`: Penguin's built-in device list, which `init` adds to every project
  whether or not the firmware uses those paths.
- `implicit`: a `/dev` node with no `poll` model, which always reports ready.

`summary.json` has the totals and the five most-used entries as
`default_answers`. A process that makes thousands of reads per second of one of
these is probably looping on an answer it can't use. `/sys` and `/proc/sys`
nodes, and the driver's default `mmap`, are not counted. Projects created before
the `expert` tag existed need a new `penguin init` for those entries to count.

Leave `provenance` unset on models you author intentionally — only tagged
defaults self-report. Overriding one of Penguin's models in a patch drops its tag.

```yaml
/dev/discovered:
  read:  {model: zero,    provenance: default}
  write: {model: discard, provenance: default}
```

A model you write in `config.yaml` replaces a generated `provenance: default`
stub for the same operation (and, for `ioctl`, the same command). Everything
else in a patch is applied on top of `config.yaml` as usual, including Penguin's
built-in device list (`provenance: expert`): to change one of those, put your
model in a file in `patches/`. penguin warns when a patch overrides a value from
`config.yaml`.

## Disabling an entry, and `/dev` paths that conflict

Patches merge into earlier patches and can't delete a key. To switch off an
entry an earlier patch added (for example an auto-generated default), set
`disabled: true` on it in a later patch. penguin then doesn't create it.

```yaml
pseudofiles:
  /dev/foo/bar:
    disabled: true
```

A `/dev` path can't be both a device node and a directory, so `/dev/foo` and
`/dev/foo/bar` can't both be modeled. When a config has both, penguin keeps one
and reports the other as an error that names both paths:

- the device `/dev/foo` is kept and every path under it is dropped, unless
- `/dev/foo` is an auto-generated default (all its models tagged
  `provenance: default`) and a path under it is not; then `/dev/foo` is dropped.

To choose the other way, set `disabled: true` on the entry penguin kept.

Every `/dev` node penguin meant to create but didn't (dropped by this rule,
conflicting with a node a plugin registered, or refused by the guest driver)
is listed with its reason in `devfs_failures.yaml` in the results directory,
and counted as `devfs_failures` in `summary.json`.

---

## Custom models (`@register_model`)

When declarative models aren't enough, register a Python mixin under a name and
select it from YAML with `model: custom`. This is the low-friction "expand with
Python" path — far less boilerplate than a full backing class.

Drop a file in the project's `plugins.d/` (auto-loaded — see
[local_plugins.md](local_plugins.md)):

```python
# plugins.d/my_models.py
from hyperfile.models.registry import register_model
from hyperfile.models.read import ReadBufWrapper

@register_model("read", "my_sensor")
class MySensorRead(ReadBufWrapper):
    def __init__(self, *, scale=1, **kwargs):
        super().__init__(buffer=str(42 * scale).encode(), **kwargs)
```

Then in `config.yaml` — `model_name` selects the registered model and any extra
keys are forwarded to its constructor:

```yaml
pseudofiles:
  /dev/sensor:
    read: {model: custom, model_name: my_sensor, scale: 10}
```

`register_model(domain, name)` supports the `read`, `write`, `poll`, `lseek`,
`mmap`, `open`, and `release` domains. The mixin follows the same VFS contract
as the built-ins (generator methods, `ptregs.retval`, `super().__init__(**kwargs)`).
For a model that owns the *entire* file-operations surface in one class, use a
backing class instead (`plugin: file:ClassName`) — see
[plugins.md](plugins.md#pseudofiles).

A backing file is imported once per run, so devices whose classes are in the
same file share its module-level variables, and devices that use the same class
share its class attributes. Keep state that belongs to one device in `self`. If
the file is also loaded as a plugin, that is a second copy: share state between a
plugin and a device through `plugins.<name>`.

## When a model raises

If a plugin function or backing class raises an exception, the guest's call fails
with `EIO` (`poll()` reports no events), and the log has the device and the
traceback.
