# Handoff to the integration test developer: Linux updates, `ur update`

*2026-12-09. For the developer who writes INTEGRATION.md section 10's tests in `server/sidecare2e`. Thirteen tests joined: UPD-1 to UPD-13. No existing test changed. The design is entry 17 of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md#17-linux-updates-ur-checks-the-signed-sums-and-updates-itself-co-105), whose Tests section holds every test's text. The implementation developer's note is [UPDATES-HANDOFF.md](UPDATES-HANDOFF.md).*

## What changed

- The owner chose a self-updater for Linux (CO-105): "A self-updater", whose option read "`ur` checks the signed SHA256SUMS file and updates itself."
- The owner chose to build it now (CO-107): "Before the merge, with M6 (Recommended)", whose option read "`ur update`, the daily check and the release layout ship in the first release, so every Linux install can update itself from the start."
- So UPD-1 to UPD-11 and UPD-13 gate version 0, like entry 10's TEEP tests. Their milestone is M6, and wave 3, "M6 and M7: teams, receiving mail, updates", orders them.
- UPD-12, `ur doctor`'s and the uninstall script's part, gates the second pass with entry 8. Its milestone is "second pass, on M3", and wave 8 orders it after entry 16's OVR tests.
- Section 10 now plans 413 tests: 165 P0, 233 P1 and 15 P2. Version 0's gate grows from 147 tests to 159. The `stack` leg-runs come to 692, still at most 91 hours, and UPD-6 adds a device leg.
- UPD-1, UPD-2, UPD-3, UPD-4, UPD-5, UPD-8, UPD-10 and UPD-13 are P0. Each guards what a person trusts an update for: that it is signed, never older, never stuck halfway, never anyone else's act, and names no one.

## The tests

| Test | What it proves | It needs |
|---|---|---|
| [UPD-1](DESIGN-SECOND-PASS.md#upd-1) | A script install updates after one preview and one yes; one rename switches; harness entries and the unit keep `/usr/local/bin/ur`; the daemon restarts at idle | a Debian container with install.sh's layout and a sudoers entry that asks a password; the stand-ins; recorded harnesses |
| [UPD-2](DESIGN-SECOND-PASS.md#upd-2) | Both signatures or nothing: each broken signature, listing or hash is refused before anything runs; ur.io's published keys are never read; a cached archive swapped before the copy fails the second check | release fixtures broken one way each; a process that swaps the cached file |
| [UPD-3](DESIGN-SECOND-PASS.md#upd-3) | No older statement or release; an expired statement still moves forward with a warning; a clock set back, ahead or before `signed` is named, never trusted alone | the stand-in for ur.io; the stack's clock, and a container clock set apart from the api's |
| [UPD-4](DESIGN-SECOND-PASS.md#upd-4) | A failed self-test switches back; `--rollback`; an update cut off between any two steps leaves `ur` working and is cleaned up next time | a release whose binary exits at start; a harness that kills `ur update` between steps; a disk that fills |
| [UPD-5](DESIGN-SECOND-PASS.md#upd-5) | `.deb`, `.rpm` (with and without dnf) and `.pkg.tar.zst` update through their managers; no package file written by `ur` | four Linux containers, one per package kind; a watch on `/usr/bin/` |
| [UPD-6](DESIGN-SECOND-PASS.md#upd-6) | A snap, Homebrew, a cloud image, a source build, macOS and Windows are named and left alone | containers laid out as each; a Mac and a Windows computer |
| [UPD-7](DESIGN-SECOND-PASS.md#upd-7) | New release keys only through key statements, read in order; a broken or missing statement stops the update | the test release keys, pairs 1 to 3, and their statements |
| [UPD-8](DESIGN-SECOND-PASS.md#upd-8) | One GET a day per person at a varying minute, naming no one; nothing reaches URnetwork's services; `HTTPS_PROXY` honored; no exit used | the stand-ins recording every request and header; the stack's clock over 30 days |
| [UPD-9](DESIGN-SECOND-PASS.md#upd-9) | `--daily off` for a person; `/etc/ur/update.json` for everyone, and it wins | the stand-in for ur.io recording requests |
| [UPD-10](DESIGN-SECOND-PASS.md#upd-10) | Only the person: an agent is refused, `sudo ur update` is refused, `--yes` runs from cron only where `sudo -n` needs no password | a pseudo-terminal; recorded harnesses; two sudoers setups |
| [UPD-11](DESIGN-SECOND-PASS.md#upd-11) | install.sh's layout and its last lines; `ur setup` adds nothing; every entry, seal, unit and manifest keeps the stable path across two updates | a fresh Debian container; Claude Code and Codex |
| [UPD-12](DESIGN-SECOND-PASS.md#upd-12) | `ur doctor`'s Updates check and the uninstall script's layout, with entry 8 | the same containers; the stack's clock |
| [UPD-13](DESIGN-SECOND-PASS.md#upd-13) | Every download stops at its cap or listed size, install.sh's too; the part kept is removed | stand-ins that send without end, past the listed size, or short |

## The changed tests

None. No test assumed Q-REPO-6's recommended answer, and entry 8's INST tests don't change: UPD-12 covers what entry 17 adds to them.

## patch27, and how to render it

- `patch27_upd.py` goes into e2e-plan when the entry is folded. It runs only after `patch26_ovr.py`, whose words it anchors on, and so after patches 14 to 26 in order.
- On a copy: apply patches 14 to 26, then run `python3 patch27_upd.py --into DIR`, then `render.py` and `check.py` in DIR.
- It refuses before patch26, a second time, and without `--into`, writing nothing.
- It adds `specs18.txt`, which spec.py reads after `specs17.txt` in their numbers' order.
- Never run e2e-plan's `insert.py`.
- Until the fold, build the tests from the entry's Tests section. Its text is what the patch renders.

## What the harness needs (section 10.8)

[INTEGRATION-SECOND-PASS.md](INTEGRATION-SECOND-PASS.md#4-what-the-harness-needs) lists these for UPD-1 to UPD-13; the new ones are marked as it marks them.
- **Linux containers**, as INST's: Debian with install.sh's layout and with the `.deb`, Fedora with the `.rpm`, a Fedora-like one with `rpm` and no `dnf`, Arch with the `.pkg.tar.zst`, a snap's layout with `$SNAP`, Homebrew's prefix, an indexer image with `/etc/ur/image`, and a source build.
- **A stand-in for ur.io** (new). It serves a test release's signed `latest.json`, with `signed`, `expires` and `sizes`, the sums, both signatures and the key statements. It can replay an older statement, serve one past its expiry, withhold a key statement, break one signature, and send without end. It records every request with its headers.
- **A stand-in GitHub release** (new). It serves archives and packages, one with bytes past its listed size, one without end and one short, and records every request.
- **The test release keys** (new): pairs 1 to 3, RSA-4096 and ML-DSA-87, test builds that pin each, and the key statements between them.
- **The stack's clock**, with a way to set a container's wall clock apart from the api's time.
- A pseudo-terminal; recorded harnesses; two sudoers setups; a process that swaps a cached file; a watch on `/usr/bin/`; a harness that kills a process between steps; a disk that fills.
- **Device legs** for UPD-6: a Mac and a Windows computer.

## Rules

- **The stand-ins are the only release hosts.** No test reaches ur.io or GitHub, and there is no live leg.
- **Test keys only.** No fixture holds a production release key, and no test build pins one.
- **No `ur` process runs as root.** Assert that `sudo` ran only the steps the preview named.
- **Nothing reaches URnetwork's services about updates.** Assert that requests carry no cookie, query, version, account, token, sidecar or device id.
- **A refusal changes nothing.** Assert that nothing under `/usr/local/` or owned by a package changed, and that no `sudo` ran.
- **The gate.** UPD-1 to UPD-11 and UPD-13 gate version 0 with the rest (10.7); UPD-12 waits for entry 8.
