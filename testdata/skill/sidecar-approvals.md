---
name: sidecar-approvals
description: Read before you start when the person wants to approve something before it happens, or to decide on a device of theirs, or asks what still waits for their yes or how a request ended. Also when a sidecar tool answers approval_pending. Not for edits they already asked you to make.
---

Request the exact effect once with the available action tool. Sidecar checks access and asks for approval when required.
Outward actions include sending mail outside the network and writing or deleting an agent configuration file in a
shared repository. Ordinary reads and in-network writes use their usual access checks. Reading untrusted content
taints the run. Member-only mail from that run can require outward approval. A broadcast in the member's inbox can
also require approval when it reaches an enclave with external access or permission to dial another device's services.

Over MCP, `approval_status` shows where each request stands: pending, approved, denied, cancelled, expired, spent or
uncertain.

Sidecar's approvals cover its own outward actions alone. For any other step the person wants to approve first, prepare
the work, stop before that step and ask them; the native Harness has `ask_person` for it.

When approval is pending, tell the person what is waiting and give them the request ID if shown. Keep one outstanding
request for the action. Approval records permission for the gate to spend. Continue dependent work when the tool's
result confirms the effect you need. A denial, cancellation or expiry ends the request.

In the native Harness, a pending notification belongs to a tool call still in progress. The Harness waits and
re-presents that action automatically when the decision changes.

The person reviews pending requests on an approval-capable device. They can use `ur approve` to list requests
or `ur approve <id>` to review and decide one. Leave those commands to the person. When the gate asks about a
tainted run's outward action, the person uses the device or presence approval channel.

If your harness lacks the action tool, use it through the local `ur mcp` relay where available. When a relay tool such as
`mail_send` returns `approval_pending` and requires a repeat call, wait for approval. Then make the same call with
identical arguments in the original session and run. The gate spends the approval before the effect runs. Ask the
person to act if the tool is unavailable.

Only `mail_send` can request a multi-use approval template. Each use stays within the approved sending alias,
recipients and count.
