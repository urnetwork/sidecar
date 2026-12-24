---
name: sidecar-publish
description: Read before you start when the person wants friends, customers or anyone else to open a page or app from this computer in an ordinary browser, at a secure web address, wants to choose who may visit and for how long, or wants it taken offline. Not for building files for another web host.
---

Publishing serves a port on 127.0.0.1 of this device at `https://<host>.<net>.ur.network`, for example
`app.<net>.ur.network` for the host `app`, or `<net>.ur.network` itself for `@`. A host is one label or `@`, on port
443, 8443, 8883 or 5671. TLS ends on this device, with its own key.

## Publishing

- `tls_publish` publishes a local port. This outward action needs a grant. Explain who may visit and for how
  long. After `approval_pending`, wait for the person's decision before repeating the same call
  (read `sidecar-approvals`).
- `tls_unpublish` ends this device's publication and revokes its grant immediately.
- In a terminal use `ur bridge public-tls <host>:<local port>`, `ur bridge public-tls --status` to list
  publications or `ur bridge public-tls --stop <host>` to end one.

## Who may open it

- members (default) admits signed-in network members.
- members-device also requires a consented device.
- accounts admits any signed-in URnetwork account (`--sign-in`).
- invited limits sign-in to accounts on the endpoint's invite list.
- link admits anyone with a signed link until the grant ends.
- public requires no sign-in. The service checks its own callers.

Signed-in audiences initially require sign-in everywhere. Only the person sets optional or public routes,
invites and visitor payment in the app or with `ur bridge public-tls --rules <host>`.

Upgrade the front and service together before enabling sign-in. On required and optional routes the service
must verify signed-in visitors' HS256 bearer tokens with the endpoint secret delivered privately by the
local sidecar. Use the registered listener or the service's own private directory on Linux or macOS. Never
read, copy or expose that secret for a task. There is no visitor key URL. Missing delivery returns 503
for signed-in requests. Older sessions without a verified user need fresh sign-in. Never substitute a
membership id. Public routes preserve callers' headers.

## Not supported

- A tool publishes only a port on 127.0.0.1; only the person may name another local address. Signed-in requests require loopback.
- The daemon's own API and MCP ports, and services that answer like agent control panels, are refused.
- Raw TCP, in place of HTTP, is allowed only for the public and link audiences.
- A host that is a device's name or the system's is refused: choose another.

Publish only what the person asked to expose, to the audience they chose, for the time the task needs, and end it with
`tls_unpublish` when done.
