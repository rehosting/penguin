# VM snapshots

A snapshot stores the running guest (memory, devices, disk). A later run can
start from it instead of booting the firmware again.

It stores the **guest**, not the analysis session: after a restore most hooks and
all modelled files are dead (see [Limits](#limits)). Use a snapshot to get back to
a booted service quickly, for example to send it many different requests. For
hooks, boot normally.

## Save

Allow saving in the config:

```yaml
core:
  snapshot:
    save_at: manual        # or readiness
    tag: warm              # name of the snapshot; default "boot"
    stop_after_save: true  # end the run once it is saved
```

`save_at: manual` saves when you ask for it, in one of these ways:

- **From the host,** with `remotectrl: {}` in `plugins`. In the run's container:
  `snapshot save --when now`. It waits, and its exit status says whether the
  snapshot was saved. `--tag NAME` uses another tag. Without `--when now` the
  save waits for the next system call (`--proc NAME`: of that process), or with
  `--when symbol --symbol NAME` until that function runs; the log then says when
  it is saved.
- **From the guest,** for example at the end of a start script:
  `/igloo/utils/send_hypercall snapshot_save warm now`.
- **From a plugin:** `plugins.get_plugin_by_name("Snapshot").request_save(when="now")`,
  for example a few seconds after `NetBinds` reports the port you wait for.

`save_at: readiness` saves by itself when Penguin has finished setting up the
guest, just before the firmware's init starts. Restoring it skips Penguin's boot
time only: the firmware's own services still have to start. It can't wait for "the
firmware is up", as nothing tells Penguin when that is. If you need that, use
`manual`.

A snapshot is 40 to 100 MB for a small guest and grows with every run that is
restored from it. While a snapshot is being replaced, both are on disk.

**If a save fails** (the disk is full, say), the log has `Snapshot 'warm' was NOT
saved`, the guest goes on, and older snapshots stay as they were. With
`stop_after_save` the run ends and `penguin run` exits with status 1, also if the
run ended before anything was saved.

## Restore

```sh
penguin run projects/x --from-snapshot warm
```

The `snapshot` section doesn't need to be in the config. The run uses the config
the snapshot was made with, not your current `config.yaml`. With
`--ignore-saved-config` it uses the current one; what shaped the boot (kernel,
architecture, memory, `env`, NVRAM, network devices, the set of modelled files,
the firmware and Penguin's own guest files) must still be the same.

**If the snapshot can't be used,** `penguin run` says why and stops. It never boots
the firmware from the start instead. Reasons besides those above:

- There is no such tag, or a file of the snapshot is damaged.
- The disk image `image_*.qcow2` that it was saved over is gone, or was made
  again. A new image doesn't fit the snapshot, even if the firmware is the same.
- The kernel is another build of the same version, after a Penguin upgrade.

The restored guest writes to the snapshot's file, so only one run at a time can
use it. The snapshot itself doesn't change: each restore starts from the same
point. `snapshot load --tag NAME` in the container goes back to a snapshot within
the running guest.

## Files

Snapshots are in the project's `qcows/`:

| File | |
|---|---|
| `snapshot_NAME.qcow2` | the guest's disk and memory. All tags saved in one run are in one file, named after the first |
| `snapshot_NAME.meta.json`, `snapshot_NAME.config.yaml` | what the guest booted from, and the config |
| `image_*.qcow2` | the disk image that `snapshot_NAME.qcow2` needs. Don't delete it while you want the snapshot |
| `snapshot_TAG.host.json` | plugin state, such as open ports and VPN bridges |
| `unsaved_*` | the disk of a run that hasn't saved anything yet; removed when it ends |

- **Saving a tag again** replaces it once the new one is complete. If the old file
  held other tags, they are kept in a file of their own.
- **To delete a snapshot,** remove its `snapshot_NAME.*` files, with every tag in it.
- **To share one,** use `penguin pack projects/x --with-snapshot warm`. It includes
  the whole file with every tag in it, and fails if there is no such snapshot.

## Limits

A restored run logs one warning that lists what is affected in it.

- **Hooks don't fire:** syscall hooks, uprobes and kprobes, and with them the
  plugins that use them, such as exec and process tracking and the syscall log.
  The ids are in the guest, but the handlers were in the process that saved it.
  If the save happened while Penguin was still installing hooks, some may start to
  work after a while; don't rely on it. Saving in a restored run needs
  `--when now` for the same reason.
- **Modelled files in `/proc`, `/sys` and `/dev` fail** or return wrong data. A
  program that trusts the length it gets from `read()` can crash on it, which is
  not a bug in the firmware.
- **`/igloo/shared` is dead** (`core.shared_dir`, `core.core_dumps`): `Protocol
  error`. Penguin's 9p server doesn't know the restored guest's session, and a
  new mount would be needed.
- **These work:** ports and VPN bridges (also new ones), crash records, guest
  commands, NVRAM values inside the guest, and the guest's clock.
- **Saving while requests go through a VPN bridge** can cut the bridges and guest
  commands of the run that saves. The snapshot is fine. Use `stop_after_save`, or
  save while nothing is connected.
- **Connections** that were open at the save are gone for the peer.
