---
name: sidecar-publish
description: Read when a task needs a web service on this device reachable over HTTPS at a host name of the network, such as app.<net>.ur.network, covering who may open it, its sign-in switch, and what publishing asks.
---

Publishing serves a port on 127.0.0.1 of this device at `https://<host>.<net>.ur.network`, for example
`app.<net>.ur.network` for the host `app`, or `<net>.ur.network` itself for `@`. A host is one label or `@`, on port
443, 8443, 8883 or 5671. TLS ends on this device, with its own key.

## Publishing

- `tls_publish` publishes a local port at a host. It is an outward action: unless a grant covers it, it answers
  `approval_pending`, and the same call made again after the person decides publishes (read `sidecar-approvals`).
  Say who the service is for and how long it should stay up; the person approves that audience and expiry.
- `tls_unpublish` ends this device's publish of a host and revokes its grant. It never waits.
- In a terminal, `ur bridge public-tls <host>:<local port>` publishes, `ur bridge public-tls --status` lists this
  device's publishes, and `ur bridge public-tls --stop <host>` ends one.

## Who may open it

The audience decides. Sign-in with URnetwork is the default:

- members, the default: the network's members, signed in;
- members-device: members on one of their consented devices;
- accounts: anyone signed in with a URnetwork account, which the terminal's `--sign-in` switch chooses;
- invited: the accounts on the endpoint's invite list;
- link: whoever holds a signed link, until the grant ends;
- public: anyone, with no sign-in, so the service checks its own callers.

Under a signed-in audience every route requires sign-in until the person makes some optional or public. Routes, the
invite list and whether visitors pay for their own traffic are the person's to set, with
`ur bridge public-tls --rules <host>` or in the app; no tool writes them. On a signed-in route the service receives a
bearer token naming the visitor, checkable against `/.well-known/ur/jwks.json`; on a public route the visitor's own
headers pass unchanged.

## Not supported

- A tool publishes only a port on 127.0.0.1; another local address is the person's to name in their terminal.
- The daemon's own API and MCP ports, and services that answer like agent control panels, are refused.
- Raw TCP, in place of HTTP, is allowed only for the public and link audiences.
- A host that is a device's name or the system's is refused: choose another.

Publish only what the person asked to expose, to the audience they chose, for the time the task needs, and end it with
`tls_unpublish` when done.
