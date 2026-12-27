# Handoff to the implementation developer: Linux updates, `ur update`

*2026-12-09. For the developer who builds `ur`'s CLI, its daemon and the release tooling. The design is entry 17 of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md#17-linux-updates-ur-checks-the-signed-sums-and-updates-itself-co-105). It adds DESIGN-COMPUTE.md §45 and changes DESIGN.md §2.8, §4.10, §4.14, §4.16 to §4.18, §5.8, §16.7 and §18.9, DESIGN-DEFER.md's entry for apt and yum repositories, and DESIGN-COMPUTE.md §11.3, §38 and the registers. Like entry 10, it is built now, with DESIGN's M6, before the merge. No code has changed. The end-to-end tests are the integration test developer's: [UPDATES-E2E-HANDOFF.md](UPDATES-E2E-HANDOFF.md).*

*2026-12-16: entry 17 is folded in, in commit c8f8f8efc (QD-1838): §45 now stands in DESIGN-COMPUTE.md, under the headings the links below name, its changes in DESIGN.md, DESIGN-DEFER.md and DESIGN-UI.md, and UPD-1 to UPD-13 in [INTEGRATION.md](INTEGRATION.md#upd-1) section 10. The entry's own text, its Summary, "When it lands" and numbered items among it, is DESIGN-SECOND-PASS.md as of that commit.*

*2026-12-23: [owner decision 1149](DESIGN.md#od-1149) changes part of this. `ur`'s releases are on GitHub, in the sidecar repository, and the two keys that sign the apps' releases sign them, Ed25519 and ML-DSA-87. What this page says about RSA-4096, release files on ur.io, promotions and key statements is the older plan. [§45](DESIGN-COMPUTE.md#455-how-ur-came-and-who-updates-it) has the text that holds.*

## What was decided

On 2026-12-09 the owner answered Q-REPO-6, how Linux users update `ur` when version 1 ships no apt or yum repository ([owner decision 213](DESIGN.md#od-213)). The owner chose "A self-updater", whose option read: "`ur` checks the signed SHA256SUMS file and updates itself." (CO-105). The recommended answer, re-running install.sh, had stood as the design, marked "proposed".

Asked when to build it, the owner chose "Before the merge, with M6 (Recommended)", whose option read: "`ur update`, the daily check and the release layout ship in the first release, so every Linux install can update itself from the start. About 1 to 1.5 engineer-months, and 11 of its 12 tests gate version 0." (CO-107). A thirteenth test, UPD-13, joined afterward and gates version 0 too.

What the design does with that ([§45](DESIGN-COMPUTE.md#455-how-ur-came-and-who-updates-it)):
- **Trust.** Nothing is used until both release keys' signatures over the sums verify, RSA-4096 and ML-DSA-87, under the keys built into the running `ur`. The keys ur.io publishes are never read (D-UPD-2).
- **Never backward.** The person's update state keeps the highest version a verified statement named. An older statement is refused, and no release below the running one is installed (D-UPD-3).
- **Freshness.** `latest.json` carries `signed`, `expires` (60 days after `signed`) and `sizes`. The holders promote the newest release again when 30 days pass without a promotion. An expired statement still moves `ur` forward, with a warning (D-UPD-4). Age is judged by the latest of the computer's clock, the api's time and `signed` (D-UPD-16).
- **Every download is capped.** Fixed caps before verifying; each artifact stops past its listed size (D-UPD-17).
- **New release keys** are trusted only through key statements signed by both the old pair and the new one, read in order (D-UPD-5).
- **A script install** keeps each release in `/usr/local/lib/ur/<version>/`, root's, with `/usr/local/bin/ur` a link to the one in use, and keeps the release before it (D-UPD-6). `ur` writes that stable path, never a release's folder (D-UPD-7). An update is one preview, one yes, the root steps through `sudo`, one rename, a self-test and an automatic way back (D-UPD-8). Daemons restart at their next idle minute (D-UPD-9).
- **A package install** goes through its own manager, and `ur` writes no file a package owns (D-UPD-10).
- **Everything else is named, not touched:** a snap, Homebrew, a cloud VM, macOS, Windows and builds from source (D-UPD-1).
- **The daily check** runs once a day per person, at a random minute, naming no person, computer or version, over the computer's own routes (D-UPD-11, D-UPD-12).
- **Only the person updates `ur`.** Never root, never an agent; `--yes` only where `sudo -n` needs no password (D-UPD-13).
- install.sh, `ur status`, the console and `ur install` follow (D-UPD-14); built before the merge with M6 (D-UPD-15).

## Read first

1. Entry 17's Summary and "When it lands".
2. [§45.5](DESIGN-COMPUTE.md#455-how-ur-came-and-who-updates-it) to [§45.9](DESIGN-COMPUTE.md#459-updating-a-package-install): who updates which install, the layout, the check's trust with the clock and the caps, and the two ways to apply.
3. [§45.10](DESIGN-COMPUTE.md#4510-when-it-checks) to [§45.13](DESIGN-COMPUTE.md#4513-what-changes-around-it): the daily check, what it shows, the command and what changes around it.
4. [§45.16](DESIGN-COMPUTE.md#4516-decisions-proposed) and [§45.17](DESIGN-COMPUTE.md#4517-questions): D-UPD-1 to D-UPD-17 and Q-UPD-1 to Q-UPD-17.
5. The entry's items 8 to 13 (DESIGN.md §4.10), 19 to 22 (§5.8, §16.7, §18.9), 37 and 38 (§11.3, D-ENC-22), and 42 to 47 (§38, with entry 8).
6. The entry's Tests: UPD-1 to UPD-13. These are the end-to-end tests your code has to pass.

## Build this

| # | What | In the design | In the code |
|---|---|---|---|
| 1 | The release statement: `latest.json` gains `signed`, `expires` and `sizes`; `ur-promote.zsh` writes them, never moves `latest.json` backward, and promotes the newest release again after 30 days without one; a key change publishes `release-keys-<n>.json` under `app/ur/keys/`, signed by both pairs | §45.7; DESIGN §4.10, §4.16 (items 9, 16) | `ur-promote.zsh`; the release files under mmm's `ur.io/astro/public/app/` |
| 2 | The check's trust: both signatures under the pinned keys, `latest.json` and the needed file listed in the sums, the floor, key statements read in order | §45.7; D-UPD-2, D-UPD-3, D-UPD-5 | `attest_release.go`'s SSHSIG check and `attest_policy_root.go`'s pin; the ML-DSA-87 half beside them, shared with `ur release verify` |
| 3 | Judge age by the latest of three times. Cap reads at 64 KiB, 1 MiB, 16 KiB and 64 KiB before verifying and at the listed sizes afterward. | §45.7, D-UPD-16, D-UPD-17, QD-2001 | `api_client.go` keeps the latest accepted §7.4 Date and receipt time. `cli/cmd_update_clock.go` uses a running daemon's freshest reading for up to a day, with no new service request. |
| 4 | install.sh: the release folder and the links; every download capped; the release's signed date and the daily-check line printed; no check of `expires` | §45.6, §45.13; DESIGN §4.10 (items 8, 10) | install.sh, beside `latest.json` under mmm's `ur.io/astro/public/app/` |
| 5 | The stable path wherever `ur` writes its own path | §45.6; D-UPD-7; DESIGN §5.8, §16.7 (items 19 to 21) | `cli/cmd_install_daemon.go` and `cli/unit*.go`; `urHarnessExecutable` in `cli/cmd_install_harness.go`; the hook command in `cli/cmd_daemon.go`; `cli/cmd_gateway_uninstall.go`. Their path comes from `os.Executable()` today, which on Linux resolves to the release's folder |
| 6 | `ur update` for a script install: fetch and check as the person; the preview (CN21) and one question; `sudo` for the copy into `.incoming/`, the second check, the unpack and the one rename; the self-test; the way back; cleanup | §45.8, §45.12; D-UPD-8, D-UPD-13 | a new `cli/cmd_update.go` with its helpers |
| 7 | Package installs: `dpkg -S`, `rpm -qf` or `pacman -Qo`; the next package copied into `/var/cache/ur/` and checked again; `apt-get` (or `dpkg -i`), `dnf` (or `rpm -U`) or `pacman -U` through `sudo` | §45.9; D-UPD-10 | the same, with the uninstall script's finds (§38.14) |
| 8 | The other installs named: a snap, Homebrew, `/etc/ur/image`, macOS, Windows, a source build | §45.5; D-UPD-1 | the same; `/etc/ur/image` written by build's image pipeline |
| 9 | The daily check: one daemon per person, by a lock; a random minute; retries; `ur status`'s line; the console's hint line (CN1); `--daily on\|off` and `/etc/ur/update.json` | §45.10, §45.11; D-UPD-11, D-UPD-12 | a new job among the root's `daemon_` files; `cli/cmd_status.go`; the console |
| 10 | Daemons after an update: each restarts through its unit at its next idle minute, within 24 hours, or at once with `--restart now` | §45.8; D-UPD-9; DESIGN §5.8 (item 19) | `cli/unit*.go`; the daemon's idle state |

All of it is M6, before the merge. The order:
1. Items 1 and 2. Nothing installs without them.
2. Items 3, 4 and 5 together. The layout and the stable path must be in the first release anyone installs.
3. Items 6 to 10.

M6's exit adds UPD-1 to UPD-11 and UPD-13 passing.

## What waits for entry 8

Entry 8's commands are built in the second pass, so these parts of entry 17 come with them, and UPD-12 tests them:
- `ur doctor`'s Updates check, and its fix for an entry naming a release's folder (items 45, 46);
- the uninstall script's part: it finds a script install by its link into `/usr/local/lib/ur/`, removes that folder whole with the person's update state and cache, and names and keeps `/etc/ur/update.json` (items 42 to 44);
- install.sh's "Next: ur setup" line, entry 8's, before the daily-check line (item 47). Until then install.sh prints the daily-check line alone.

## What follows the current documents until the fold

- DESIGN.md, DESIGN-DEFER.md and DESIGN-COMPUTE.md stay as they are until the second pass folds entry 17. Build M6's update work from the entry, as entry 10's TEE work is built. Where they disagree, the entry governs these parts alone: "v0 has no self-updater" (DESIGN §4.10), Q-REPO-6 marked "proposed", the Linux row's paths, and §11.3's cloud indexer that "updates as any Linux host does".
- Everything else follows the current documents. Entry 16 is built in the second pass (CO-106), so M12b builds the absorption the current design describes; nothing here touches it.
- No apt or yum repository is built. DESIGN-DEFER.md keeps the entry, now Later.
- macOS and Windows keep their channels: Homebrew, the notarized `.pkg` and winget come with v1 (DESIGN §4.18). `ur update` only checks there.
- Cloud VMs keep the wizard's planned move to the newest image ([owner decision 817](DESIGN.md#od-817)). `ur update` names it.

## What waits, and on whom

Nothing in entry 17 waits on another company, so Appendix K gains no row. K-51, the person's own command at the terminal, now names `ur update`'s question. Without a terminal, `ur update` changes nothing unless `--yes` says so, and `--yes` goes on only where `sudo -n` needs no password. A daemon waiting for its idle minute holds nothing, since the release before keeps running until then.

## Rules that are easy to miss

- **Root owns every release folder and the links, and `ur` never runs as root.** `sudo ur update` is refused, with the right command; `ur` runs `sudo` only for the steps the preview named.
- **Check the archive again where only root can write.** A process of the person's could swap the cached copy between the first check and the copy.
- **One rename switches the release.** Make the new link beside the old, then rename it over `/usr/local/bin/ur`. A failed self-test renames the old one back at once.
- **Never write a file a package owns.** The package manager replaces them.
- **Both signatures, always, under the pinned keys.** Never read the keys ur.io publishes, and never trust a pair `ur` didn't reach through key statements.
- **A check names no one.** One GET, User-Agent `ur`, no cookie, query, id or version; the computer's own routes, never an exit; nothing reported anywhere.
- **No agent updates `ur`.** A caller with a harness process among its ancestors is refused; `--check` and `--dry-run` change nothing and run anywhere.
- **The clock.** Judge age by the latest of the computer's clock, the api's time and `signed`; name a wrong clock instead of calling a statement expired. No time makes `ur` take an older release.
- **Sizes.** Stop every download at its cap or listed size, and delete what was kept, before any hash is checked.
