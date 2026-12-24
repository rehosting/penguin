# Plugins

Plugins are a way to extend the functionality of penguin.

## The Plugin Class

All plugins should inherit from the `Plugin` base class provided by `penguin`. This class provides useful methods and properties for plugin development:

- `self.get_arg(arg_name)`: Retrieve a plugin argument by name, or None if not set.
- `self.get_arg_bool(arg_name)`: Retrieve a plugin argument as a boolean (interprets common true/false values).
- `self.logger`: A logger instance for the plugin, automatically named for the plugin class.
- `self.plugins`: Reference to the plugin manager, allowing access to other plugins (e.g., `self.plugins.other_plugin`).
- `self.name`: The name of the plugin (class name).

The plugin manager will automatically instantiate your plugin and call its `__init__` method. You do not need to handle argument parsing or plugin registration manually.

Example:

```python
from penguin import Plugin

class MyPlugin(Plugin):
    def __init__(self):
        self.logger.info(f"Initializing {self.name}")
        foo = self.get_arg("foo")
        if self.get_arg_bool("debug"):
            self.logger.setLevel("DEBUG")
```

## Plugin Arguments

In your config.yaml file, you can specify arguments for your plugin. These arguments are passed to the plugin and can be accessed using the `get_arg` or `get_arg_bool` methods. For example, if you have a plugin that takes a `foo` argument, you can specify it in your config.yaml file like this:

```yaml
plugins:
    pluginA:
        argumentA: valueA
```

Then, in your plugin, you can access the argument like this:

```python
from penguin import Plugin

class PluginA(Plugin):
    def __init__(self):
        self.argumentA = self.get_arg("argumentA")
```

## Declaring arguments with an `Args` schema (recommended)

A plugin can declare the arguments it accepts by nesting an `Args` class that
inherits from `PluginArgs` (a Pydantic model). This is **optional and fully
backwards compatible** — plugins without an `Args` class keep working exactly as
before (any arg accepted, `get_arg` returns `None` when unset). For those,
Penguin logs a warning when the config sets an argument the plugin does not use,
which usually means a typo; the run continues. Declaring `Args` adds three things:

1. **Validation** — args are checked at config-load time. Unknown keys, wrong
   types, etc. produce a clear, located error before the run starts.
2. **Defaults** — declared defaults are applied automatically, so `get_arg`
   returns the default instead of `None` when an arg is omitted.
3. **Schema & docs** — `penguin schema <plugin>` renders the declared arguments
   (types, defaults, descriptions), so users can discover what a plugin accepts
   without reading its source. Every declaring plugin is also collected into the
   generated [Plugin arguments reference](plugin_args.md).

Configure a plugin's arguments under the top-level `plugins:` section, keyed by
the plugin's name:

```yaml
plugins:
  kmods:
    allowlist: [wireguard]
```

```python
from typing import List
from pydantic import Field
from penguin import Plugin, PluginArgs

class Kmods(Plugin):
    class Args(PluginArgs):
        allowlist: List[str] = Field(default=[], description="Modules allowed to load")
        denylist:  List[str] = Field(default=[], description="Modules to block")
        quiet:     bool      = Field(default=False, description="Only log errors")

    def __init__(self):
        # get_arg now returns declared defaults when an arg is omitted
        self.allowlist = self.get_arg("allowlist")
        self.quiet = self.get_arg_bool("quiet")
```

## Plugin names

A plugin's name is its file's name without `.py`. Other spellings of it (`VPN`
for `vpn.py`, `FetchWeb` for `fetch_web.py`) mean the same plugin, in the config,
in patches and in `plugins.<name>`, and its settings apply whoever loads it first.

- Two sections for one plugin in the same file are an error if they differ. So is
  a spelling that fits two files; the exact name of a file always works.
- If a class has another name than its file (`KmodTracker` in `kmods.py`), the
  config uses the file's name. `plugins.KmodTracker` works once `kmods` is loaded.
- A file can define several plugins. Its config section applies to all of them.
  Code gets them by class name.
- A built-in plugin wins over a project file with the same name, with a warning.

`enabled: false` keeps a plugin out, also when another plugin asks for it:
`plugins.<name>` is then `None`, and a warning names both. A plugin that can't do
without it fails to load, so disable that one too.

## First-class plugin syntax (deprecated)

> **Deprecated.** A plugin that declares an `Args` schema may also be configured
> at the **top level** of the config (e.g. `kmods:` at the root instead of under
> `plugins:`). This still works but **logs a warning at load time and may be
> removed in a future release** — prefer the `plugins:` form above.

```yaml
# Deprecated — equivalent to the plugins: form above, but warns.
kmods:
  allowlist: [wireguard]
```

The top-level form is only honored for plugins that declare `Args`; any other
unknown top-level key is still rejected as a typo. Configuring the same plugin
both at the top level and under `plugins:` is an error.

Why it's deprecated: it makes the set of valid top-level keys depend on which
plugins declare `Args`, so a reader can't tell at a glance whether a top-level
key is a core config section, a plugin, or a typo — and a plugin name could one
day shadow (or be shadowed by) a reserved section. Keeping plugin args under
`plugins:` keeps that boundary explicit.

## Meta-variable templating

Config and patch files support Jinja2 templating so values that depend on the
architecture (or other settings) don't have to be hardcoded in multiple places.
Available variables: `{{ arch }}`, the arch-derived static-layout subdirs
`{{ arch_dir }}` and `{{ dylib_dir }}`, `{{ core.<field> }}` (e.g. `{{ core.mem }}`),
`{{ kernel_version }}`, and anything you define in a top-level `vars:` section.

Penguin's own auto-generated base patch uses this: instead of baking the arch
subdir into host paths, it emits `{{ arch_dir }}` / `{{ dylib_dir }}` so changing
`core.arch` reconfigures those paths automatically.

```yaml
core:
  arch: mipsel
vars:
  webroot: /www
static_files:
  "{{ webroot }}/index.html":
    type: inline_file
    contents: "running on {{ arch }} (kernel {{ kernel_version }})"
```

`vars:` is consumed at load time and does not appear in the realized config.
Files containing no `{{ }}`/`{% %}` are left untouched. `{{ kernel_version }}`
is resolved after the kernel path is selected.

## Plugin File Locations and Discovery

Plugins can be placed in several locations, and the plugin manager will search for them using common naming conventions. When you reference a plugin by name, the manager will look for files matching the plugin name (in CamelCase, snake_case, or lowercase) in the following locations:

- The directory specified by your `plugin_path` (recursively, including subdirectories)
- The project directory (`proj_dir`)
- A `plugins/` subdirectory inside your project directory

Supported file extensions are `.py` (Python source files). For example, a plugin named `MyPlugin` can be found as any of the following:

- `myplugin.py` or `MyPlugin.py` in your plugin path or project directory
- `plugins/myplugin.py` or `plugins/MyPlugin.py` in your project directory

This flexible search allows you to organize plugins as needed for your project. You do not need to specify the full path—just the plugin name.

## The Plugin Manager

The Plugin Manager manages plugin lifecycle and inter-plugin interaction. It is accessible through the `penguin.plugins` object.

### Plugin Interaction

Plugins can interact with each other through the `penguin.plugins` object. This object is a namespace that exposes plugin instances as attributes. For example, if you have a plugin named `pluginA` and a plugin named `pluginB`, you can access `pluginB` from `pluginA` like this:

```python
from penguin import Plugin, plugins

class PluginA(Plugin):
    def __init__(self):
        plugins.pluginB.do_something()
```

### Auto-Loading Plugins

If a plugin references another plugin via the Plugin Manager and that plugin is not specified in the config, the Plugin Manager will automatically load it. This allows for a more flexible plugin architecture where plugins can be added and removed without changing the config file.

```python
from penguin import Plugin, plugins

class PluginA(Plugin):
    def __init__(self):
        plugins.pluginB.do_something()
```

### Publish/Subscribe Model

Plugins can also interact with each other through a publish/subscribe model. This allows plugins to subscribe to events and publish events. This is useful for plugins that need to interact with each other but don't have a direct dependency. For example, if you have a plugin that needs to know when a new process is created, you can subscribe to the `process_created` event like this:

```python
from penguin import Plugin, plugins

class ProcessCreatedDetector(Plugin):
    def __init__(self):
        plugins.register(self, "process_created", register_notify=self.notify_subscribed)
    
    def notify_subscribed(self, event, cb):
        print(f"New subscriber to event {event} with {cb}")

    def some_analysis(self):
        print(f"New process created: {process.name}")
        args = (arg1, arg2, arg3)
        plugins.publish(self, "process_created", *args)
```

Here the `ProcessCreatedDetector` plugin lets the plugin manager know that it will publish events called "process_created" and optionally chooses to be notified every time a plugin subscribes to this event. The notification here can be important as effort is wasted publishing events if no subscribers exist.

After creating the terms of its publication it does some analysis in `some_analysis` and determines that a new process has been created. It then publishes the event "process_created" with the arguments `arg1`, `arg2`, and `arg3`. Any plugin that has subscribed to this event will be notified and can take action based on the arguments passed.

Next, we have a plugin that subscribes to the event "process_created":

```python
from penguin import Plugin, plugins

class ProcessSubscriber(Plugin):
    def __init__(self):
        plugins.subscribe(plugins.ProcessCreatedDetector, "process_created", self.process_created)

    def process_created(self, *args):
        print(f"New process created with args: {args}")
```

### Ending the run

To end the run, call `self.plugins.request_shutdown(self, reason)` instead of `self.panda.end_analysis()`,
which stops the emulator at once and cuts off other plugins' work. The request waits, up to 120s, until no
work registered with `self.plugins.begin_work(description)` is left. Call `done()` on the returned handle
when that work ends. If the work can take longer than 120s, say so with `begin_work(description, expected_s=...)`
and the request waits that long. `fetch_web` registers each bind until its fetch completes.

## Init plugins

A second family of pyplugins runs at `penguin init` time (and not during
emulation): **init plugins**, subclasses of `penguin.init_plugin.InitPlugin`.
They analyze the extracted root filesystem and generate the project's initial
config and `static_patches/`. They use the same plugin manager and
inter-plugin access as runtime plugins, but run with `panda = None`, are
discovered automatically (built-ins from `<plugin_path>/init/`, project-local
plugins from `<project>/plugins.d/`, plus `penguin init --init-plugin-path`
directories), and execute concurrently. Shared analyses are exposed as
`@cached_analysis` attributes that compute once on first access.

See `pyplugins/init/README.md` for the full authoring guide.

## Testing a plugin

A plugin's host-side logic — the files it writes, the events it emits, the
portal commands it issues — can be unit-tested with **no PANDA and no guest**
using the `penguin.testing` harness, which stands up a null backend and drives
your plugin where it lives. When you add or change a plugin, add a host test.
See [testing.md](testing.md) for the harness API (`load_pyplugin`, `drive`,
`load_module`, the `real_isf=` FFI-enum path) and the in/out-of-scope rule.
