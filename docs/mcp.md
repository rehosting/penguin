# Penguin for AI agents (MCP)

`penguin mcp PROJECT_DIR` lets an AI agent work on one project through the
[Model Context Protocol](https://modelcontextprotocol.io). The agent can change
the config, run the firmware and read the results. It can't use a shell or edit files
on your machine.

This is experimental: tool names and results can still change.

## Set it up

Create the project first, with `penguin init`. Then add the server to your MCP
client's settings. Most clients take a command and its arguments:

```json
{
  "mcpServers": {
    "penguin": {
      "command": "penguin",
      "args": ["mcp", "/path/to/projects/stride"]
    }
  }
}
```

The client starts the server and talks to it over stdin and stdout. Penguin
opens no port for it.

The firmware's own services, such as its web pages, are only reachable inside
the container. To open them from your machine during a run, choose a subnet for
the container: `"args": ["--subnet", "192.168.77.0/24", "mcp", "/path/to/..."]`.

## The tools

| Tool | What it does |
|---|---|
| `config_show` | Shows the merged config, or one option and the files that set it |
| `config_schema` | Shows the documentation of a config section or a plugin |
| `config_patch` | Checks a change, and writes it if the whole config is valid |
| `config_reset` | Undoes all changes |
| `run_start` | Starts a run with a time limit and returns at once |
| `run_status` | Says how a run is doing or how it went. Can wait up to 45 s |
| `run_stop` | Stops the run, which still writes its results |
| `results_list`, `results_read` | List and read a run's files, in pages |
| `db_query` | Runs a `SELECT` on the events in `plugins.db` |

All changes go into `patches/zz-agent.yaml`. `config.yaml` is never written. To
undo the agent's work by hand, delete that file. To keep it, rename it.

`run_status` gives a `result`:

- `completed`: the run reached its end and wrote its results. It does not mean that the firmware works.
- `stopped`: someone stopped it.
- `failed`: something went wrong, listed in `problems`. A run that wrote no `summary.json` always counts as failed.

When the client disconnects, the server stops a run that is still going, and
the run writes its results.

## Work on the running guest

With `"args": ["mcp", "--allow-live", "/path/to/..."]` the agent gets more
tools, for the run that it started itself and no other:

| Tool | What it does |
|---|---|
| `guest_exec` | Runs a shell command in the guest, as root |
| `trace_function`, `trace_syscall` | Log every call of a function or system call |
| `trace_hits`, `trace_list`, `trace_remove` | Read the logged calls, list and remove traces |
| `console` | Shows new console lines, or waits for one |
| `checkpoint`, `rollback` | Save the guest's state, and go back to it |

They need `core.guest_cmd`, `core.snapshot` and the `remotectrl` plugin, which
the agent can turn on with `config_patch`. Checkpoints are
snapshots named `agent_NAME`, so they don't replace yours. They stay in `qcows/`
until a later run saves a checkpoint with the same name.

Without the flag these tools don't exist. The flag is separate from
`--allow-host-config`, and neither turns on the other.

## Limits

**Firmware output is untrusted.** Console lines, file names and process names
can hold text meant to mislead an agent. The server returns such text under
`untrusted_guest_data`, without escape codes and hidden characters. That helps
an agent to tell data from instructions, but it can't make sure of it.

So the agent can only set options that stay inside the guest. These are refused:

- host paths outside the project, and models that use a host file
- plugins other than the shipped ones that observe or model the guest
- emulator arguments, shared directories and templates
- the `remotectrl` plugin and `core.snapshot`, unless `--allow-live` is given
- `core.network` and `core.root_shell`, which open the guest to the network

`run_start` also refuses a project that has `core.network` or `core.root_shell`
on. `penguin init` turns `root_shell` on in `static_patches/manual.yaml`; the
agent may turn it off.

To lift these limits, start the server with `--allow-host-config`. Do this only
if you would let the agent run commands in the Penguin container.

An agent that also has a shell can get around all of this by editing the
project's files.

## Use it without MCP

`penguin.mcp.config`, `runs` and `results` are plain Python modules that don't
need the MCP SDK. Scripts can use them:

```python
from penguin.mcp import config, project, results, runs

proj = project.Project("projects/stride")
config.apply(proj, {"env": {"sxid": "0150_5MS-MDM-1"}})
run = runs.Runs(proj)
run.start(timeout=120)
```
