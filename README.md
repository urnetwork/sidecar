# sidecar

**Get more from your AI.** sidecar makes AI cheaper and easier to get value from.

- **36× value on file work, projected.** Pair smaller models with a larger mentor.
- **Fewer deviations.** A goal-focused harness keeps models focused on delivering value.
- **Zero lock-in.** Mix and match any model and coordinate across machines, including private inference in verified hardware.
- **Zero extra charge for privacy.** End-to-end encryption tools built in: file storage, email, private models.
- **Instant results.** Continuously deploy and support users, from your own machines to a public HTTPS name.
- **Full audit trail.** Every action is logged in your encrypted storage for review and compliance.
- **Zero waits.** Maximum parallel scheduler keeps deliveries on time.
- **No work left behind.** Open questions and unmerged work stay in view until you finish or drop them.
- **Secrets stay secret.** Sensitive info you type goes straight to the tool, never to the model, and is redacted from your locally encrypted history.

*36× is projected, not yet measured: how much finished work you get for what you spend and how long it takes, against Opus 5.5 working alone in sidecar, for Gemma 4 26B, local and free on a 48 GB desktop, reviewed by GPT-6 Luna on a ChatGPT plan, at prices of Dec 8, mostly from price ([how tags are made](DESIGN-COMPUTE.md#40-the-model-picker-recommended-combinations-and-their-n-tags)).*

<a href="design/readme/sidecar-preview.mp4"><img alt="A 30-second preview of what's coming: Burner, Bot, programs, Bridge, storage on your own devices, setup in your own cloud, and the desktop menu bar" src="design/readme/sidecar-preview.gif" width="100%"></a>

End-to-end encrypted infrastructure for agents, storage and mail. It runs on your devices and holds your keys; URnetwork's services see only ciphertext.

The design is in [DESIGN.md](DESIGN.md) for the system, [DESIGN-COMPUTE.md](DESIGN-COMPUTE.md) for agents and compute, and [DESIGN-UI.md](DESIGN-UI.md) for the apps. Every change to it since 2026-12-06, fixes included, is in [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md) and lands in the second pass, except entry 10, TEE inference at launch, entry 17, Linux updates, two pieces of entry 20, frontier labs, and entry 22's removal of PiG, which are built before the merge.

## Services

<picture>
  <source media="(prefers-color-scheme: dark)" srcset="design/readme/services-dark.svg">
  <img alt="sidecar services: amplifiers, which get more from every model; models, each pick tagged with its value and your device's own model free; the console, the Harness full screen in a terminal; encrypted storage (evs), storage on your own devices, keys and access, agent record (MCP), Bot, enclaves for your agents and the skill packs you import, in your own cloud, email and burners, public HTTPS (tlsedge), private network (bridge), sockets and sharing, teams, encrypted search" src="design/readme/services-light.svg" width="100%">
</picture>

---

Licensed under [MPL-2.0](https://www.mozilla.org/en-US/MPL/2.0/).
