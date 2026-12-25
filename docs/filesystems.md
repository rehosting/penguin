# Firmware with several filesystems

Many devices mount more than one filesystem: a root, and for example an app partition,
`/opt`, or a writable partition with settings. `penguin init your_fw.bin` uses only the
root. If the firmware clearly mounts others, it says so:

```
Left out other filesystems that this firmware mounts: /opt (41 files). Add --layout
suggested to include them, or --interactive to choose
```

Every project has the full list in `base/extraction/filesystems.json`.

## Choose yourself

```sh
penguin init your_fw.bin --interactive
```

shows what is in the image and asks which filesystem is the root and where each of the
others goes. Enter takes the suggestion in brackets. A place that the firmware only hints
at is shown but not preselected: check it first. At the end you see the result, with a
warning if a mount hides files of the root, and can go back.

Another copy of the root, or a recovery system, is shown with the number of entries that
differ. It is never suggested as a mount.

## Without questions

| Option | What it does |
|---|---|
| `--layout suggested` | Mounts every filesystem that has a clear place |
| `--layout FILE` | Uses the answers in a file, without questions |

`--interactive` and `--layout` both write the answers to `base/extraction/layout.json`,
which `--layout` accepts for the next project. If nothing was chosen,
`suggested_layout.json` has the clear suggestions, to edit and pass to `--layout`.

A layout names filesystems by their content. For another version of the firmware,
`penguin init` stops and says which entries no longer match.

`--interactive` needs a terminal. Scripts should use `--layout`.

## Writable partitions

All chosen filesystems become part of one root filesystem, so the guest sees the files of a
settings partition, but no separate partition. If the firmware mounts it itself, that mount
still happens or fails as before. `mounts` in `base/extraction/manifest.json` says what was
put where, and which of them the device can write to.
