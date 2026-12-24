---
name: sidecar-sharing
description: Read before you start when the person wants to give someone in their network a file from here, or use of a service here for a while, asks what is shared now, or wants access they gave taken back. For a page that anyone can open in a browser, read sidecar-publish instead.
---

## Listening on a name

A socket name is an address inside the network, such as `db/primary`, or `<net>:db/primary` to name the network. Only
clients of the same network can dial it, under the network's policy.

- `socket_list`, or `ur socket ls` in a terminal, lists the network's names, marking those this daemon listens on.
- `socket_status` reports one listen: serving or draining, streams in flight, and its local port.
- `socket_listen` listens on a name and forwards each stream to a port on 127.0.0.1. Unless a grant already covers
  the name, it is outward and answers `approval_pending`: call it again with the same arguments once the person has
  decided (read `sidecar-approvals`). Ask for the expiry the task needs; the grant ends then. While the local port
  refuses connections, the listen is not serving.
- `socket_unlisten` ends a listen at once; streams already accepted carry on.
- In a terminal, `ur socket listen <addr> <target>` listens, `ur socket` shows this daemon's listens and their ends,
  and `ur socket dial <addr>` reaches a name from this host.

Names that begin with `tls/`, `smtp/`, `share/` or `ur/` are reserved and refused here. Publishing a web service is
in `sidecar-publish`, and file shares belong to `ur share`.

## Share links

`ur share add <path>` hashes a file and prints a link, `<net>:share/<token>#<secret>`.

- Who: only a sidecar of the sharer's network can redeem it, and on Community only one that reads the sharer's store.
- How often: once by default. `--count=<n>` allows n uses, and `--count=0` any number until it expires.
- How long: 24 hours by default; `--expires=<d>` sets another time, at most 30 days. A link works only while the
  sharing device's daemon runs, and is refused once the file has changed.
- `ur share` lists live shares with their remaining uses and expiry, never their links; `ur share rm <token>` ends
  one early.
- To redeem, run `ur share get - <out>` with the link on stdin, keeping the secret out of the command line and shell
  history. An interrupted download resumes.

The link carries a reusable secret. Hand it only to the person, or to whoever the person named; never write it into a
file, a repo, a message or your summary. No MCP tool makes or redeems share links: without a terminal, ask the person
to run these commands. Shared bytes count toward the network's transfer balance.
