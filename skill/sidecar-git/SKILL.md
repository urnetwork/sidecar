---
name: sidecar-git
description: >-
  Read to find sidecar repositories, clone and push a Git repository, serve a folder, or read and write files in a
  file-mode repository.
---

Use `evs_repos` to find the repository ID and whether you can write. If its result includes `url` and `ref_mode`,
use them to choose Git or file operations. If the mode is missing, use the mode your person already established or
ask them which one applies. A repository's kind does not tell you its mode.

For a Git repository, run `git clone <url>` with its `ur://` URL and then use plain Git in the clone. If the URL is
missing, use `ur://<net>/id:<repo_id>` with the hosted network's label or alias and the repository ID. Leave the
clone's author settings alone. If a push rejects your committer identity, ask your person about the identity printed
by the refusal. To serve a working folder, run `ur mount add <dir> --repo=<repo_id>`. That mount configures the
committer identity in its working clone.

If your person uses jj, run `ur jj setup` in the clone once, then use plain jj. Push with `jj git push -c @`.

The Git service uses SHA-1. It refuses SHA-256 repositories, atomic pushes, pushes to reserved refs, and commits
whose committer identity is not bound to this sidecar. It reports each ref update separately. Use the file tools
for file-mode repositories.

For a file-mode repository, use `evs_list` to find the path, `evs_read` to read it, and `evs_write` with the version
you read. Writing an agent-config file in a shared repository waits for your person's approval.

These steps also work via the `ur` CLI when your harness has no MCP integration. Start `ur mcp` over standard input
and output with one JSON-RPC message per line. Call `initialize` with `protocolVersion` set to `2025-11-25`, empty
`capabilities`, and `clientInfo` with a name and version. After the server confirms that version, send
`notifications/initialized`. Use `tools/list` for argument schemas and `tools/call` for repository and file tools.
