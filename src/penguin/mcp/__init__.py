"""
penguin.mcp
===========

The change-config, run, read-results loop as plain functions, and an MCP
server (``penguin mcp PROJECT_DIR``) that offers them as tools.

- ``project``: one project directory, and path checks that keep callers in it
- ``config``: read and check the config, and change it through one patch file
- ``runs``: start, watch and stop ``penguin run``, and say how a run went
- ``results``: bounded, paged reading of result files and ``plugins.db``
- ``server``: the MCP tools, and the only module that needs the MCP SDK
"""
