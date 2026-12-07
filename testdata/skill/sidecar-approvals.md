---
name: sidecar-approvals
description: Read when a Sidecar action is waiting for approval or when the task calls for an outward action.
---

Request the exact effect with the available action tool. Sidecar checks access and asks for approval when required.
Outward actions include sending mail outside the network and writing or deleting an agent configuration file in a
shared repository. Ordinary reads and in-network writes use their existing access checks directly.

When an approval is pending, including an `approval_pending` tool reply, tell the person what is waiting and give
them the request ID if shown. Keep one request for that action. Wait for its result before doing work that depends
on it. A denial or expiry ends that request.

The person reviews pending requests on an approval-capable device. They can use `ur approve` to list requests
or `ur approve <id>` to review and decide one. Leave those commands to the person. When the gate asks about a
tainted run's outward action, the person uses the device or presence approval channel.

If your harness has no integration for the action tool, use the tool through the local `ur mcp` relay where
available. If the action is unavailable, ask the person to act.

Only `mail_send` can request a multi-use approval template. Each use stays within the approved sending alias,
recipients and count.
