---
name: sidecar-git
description: >-
  Read before you start when the person wants code or files backed up, kept in their own repositories rather than on a
  public Git host, or wants to find, clone, push or change a project they keep there. Not for local commits and
  branches, or for work with an ordinary Git remote.
---

Use `evs_repos` to find the repository and whether you can write. If its result includes `url` and `ref_mode`,
use them to choose Git or file operations. If the mode is missing, use the mode your person already established or
ask them which one applies. A repository's kind does not tell you its mode.

For a Git repository, run `git clone <url>` with its `ur://` URL and then use plain Git in the clone. If the URL is
missing, use `ur://<net>/id:<id>` with the hosted network's label or alias and the repository's `id`. Leave the
clone's author settings alone. If a push rejects your committer identity, ask your person about the identity printed
by the refusal. To back up a project that is already a Git repository, `ur evs import <repo> <dir>` copies its
history into a repository your person administers. To serve a working folder, run
`ur mount add <dir> --repo=<repo>`, where a repository is its name or its id. That mount configures the committer identity in its working clone.

If your person uses jj, run `ur jj setup` in the clone once, then use plain jj. jj puts new files into the
change by itself, so look at `jj status` before each push and leave out what nobody meant to keep, such as a build's
output or a file with a secret. Push with `jj git push -c @`.

The Git service uses SHA-1. It refuses SHA-256 repositories, atomic pushes, pushes to reserved refs, and commits
whose committer identity is not bound to this sidecar. It reports each ref update separately. Use the file tools
for file-mode repositories.

For a file-mode repository, use `evs_list` to find the path, `evs_read` to read it, and `evs_write` with the version
you read. Writing an agent-config file in a shared repository waits for your person's approval.

These steps also work via the `ur` CLI when your harness has no MCP integration. Start `ur mcp` over standard input
and output with one JSON-RPC message per line. Call `initialize` with `protocolVersion` set to `2025-11-25`, empty
`capabilities`, and `clientInfo` with a name and version. After the server confirms that version, send
`notifications/initialized`. Use `tools/list` for argument schemas and `tools/call` for repository and file tools.
