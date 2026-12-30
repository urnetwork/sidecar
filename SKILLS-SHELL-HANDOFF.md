# Handoff: the library of skills, `ur bash` and the help of `ur`

2026-12-28. The design is [DESIGN-COMPUTE.md §60](DESIGN-COMPUTE.md#60-a-private-library-of-skills) and [§61](DESIGN-COMPUTE.md#61-ur-bash-a-shell-over-the-networks-files). Both are part of the first release (CO-220, CO-232). One session built them, on branches of eleven repositories. No released app has any of it, and no pack is published.

## For whoever merges

| # | Repository | What it brings | Waits for |
|---|---|---|---|
| 1 | sidecar | `bash/`, `urbash/`, `scriptevs/`, `skillpack/`, `skillhub/`, `knowncommands/`, `cmd/skillpack`, `ur bash`, `ur skillhub`, `skill_find` | nothing |
| 2 | server | `GET /skills/pack`, the library's files by the model routes, `POST /bash/missing-commands` | 1, whose `skillpack` and `knowncommands` it imports, and whose `api/sidecar.yml` and `metadata_list.yml` its checks read |
| 3 | sdk | the shell and the search in the apps, and the settings' controller | 1 |
| 4 | build | the stage `skill-pack` in `all/run.sh` | 1 on sidecar's main, since it runs `cmd/skillpack` |
| 5 | factury | `go run . skill-pack` in `release/` | 1 |
| 6 | localizations | 25 sentences in `keys/`, for all five apps. Two older sentences no longer stop the generator for every app | nothing. The apps' next build stops on a missing key without it |
| 7 | android, apple, windows, linux, mmm | Settings › Skills (DESIGN-UI.md T87), a session's switch (T8) and the library in the skills' search (T54). Android's word files are generated anew, with 17 sentences its code already named, and one line of the Apple app's Team page compiles again | 3, whose bindings they are built with, and 6 |
| 8 | xops | `builder/build.sh --skill-pack` | 4 |

- **The server's table** `missing_command_tally` is in the pending migration group `sidecar_missing_command`, the last of the list. Until it is promoted, the route answers 503 before it reads a body.
- **xops:** the switch sets `BUILD_SKILL_PACK_ONLY=1`, and refuses a build checkout that doesn't know it (CO-246).

- **Plain `ur` prints help alone** (CO-257, 2026-12-29), with a terminal and without one. It spoke MCP on a pipe before, and opened the console in a terminal. `ur mcp` speaks MCP, and `ur harness` opens the console. `ur install` has always written `ur mcp`, so only an entry that a person wrote by hand is affected, and `ur doctor` names it. `ur --plain` is gone: `ur harness --plain` does the same.
- **A new command brings its text.** One file in `urhelp/texts/` for each command and each one below it, `mail_list.txt` for `ur mail list`. `TestUrHelpTexts` fails for a command, option or argument without its text, and names the file. The form is in `urhelp/urhelp.go`. A branch that adds a command or an option, and is merged after this one, needs its texts too.
- **The docs of ur.io** are made from the same texts: `cd cli && go run ./ur-help-data > ur-commands.json`. It has every command and is the same from run to run, so a difference in it is a change of the help.

## For whoever releases

1. **A full build makes the pack** and attaches `urnetwork-skill-pack-<version>.zip` to the release. A failure stops no release, and the message says so.
2. **The first one is held,** since there is nothing to compare it with. The message names the change. Read the report, then run the stage once more with `SKILL_PACK_ACCEPT=<that id>`.
3. **On the release Mac,** `go run . skill-pack` shows what would change. `go run . skill-pack run --apply` checks the pack, signs its statement with both release keys, publishes it at `https://apt.ur.io/skills/pack/v1/` and reads it back.
4. **The api takes it by itself** within 15 minutes, and devices that have the library within a day. A device downloads nothing until somebody on it wants the library.
5. **To withdraw a skill,** write its name into `skill-pack/withdrawn.txt` in build, then make a pack alone and sign it.

`skill-pack/verdicts.json` names the skills that the scanners flagged. It is public, as the repository is.

## For whoever tests

- **The plan:** INTEGRATION.md, SKL-1 to SKL-20 and SHL-1 to SHL-19. Each names the functions that hold it. They are Go tests on fakes, with no model and no network.
- **SKL-8 needs SkillHub on the disk:** set `UR_SKILLHUB` to its `SkillHub` folder and `UR_SKILLHUB_TASKS` to Skill2Env's tasks. It is skipped without them.
- **On a real network, by hand,** since no test does it yet:
  - `ur bash 'ls /evs; cd /evs/<name>; git log | head'` on a repository that is Git and on one that isn't
  - `ur bash 'buffer; echo a > /evs/<name>/a; echo b > /evs/<name>/b; sync'`: one new version, not two
  - a script of an agent that sends mail: it stops at that command, and a yes sends one message
  - `ur bash ifconfig` with `ur tun` up and after `ur tun down`, on Linux, macOS and Windows: up or down with its time, the name, the MTU, the routes, the devices with their links and the counts are the tunnel's, and nothing of the computer's own network is there. The same from an agent's shell and from an agent of ours with `ur_bash`: the same tunnel, with addresses in place of names. On a phone, `ur_bash` with the app's VPN on and off
  - `ur bash` in Windows Terminal and in the older console: the arrows, Tab, Ctrl-C during `sleep 100` and at the prompt, `read -s x`, and that the console types as before once it is left
  - plain `ur` and `ur mail list -h` in Windows Terminal and over SSH: whole lines at 80 columns, and nothing waits for a key
  - `cat may.csv | ur harness "add these up"` with a real model: the answer alone is on stdout, and a purchase that it proposes asks at the terminal
  - `ur ls /evs` with a repository of passwords: its name is there and nothing in it opens
  - the library on a phone without Wi-Fi: it waits, and the page says so
  - with "Report missing commands" on, `ur bash ffmpeg` a day before: `bringyourctl bash missing-commands` has it once
- **The apps ran against stand-ins alone,** with no real build of the sdk and on no device. Each needs: the switch turned on from "Not on this device", through Downloading or Waiting for Wi-Fi, to the date and size; Delete, which turns it off; a download that fails; Remove, and that the skill goes from a second device; a screen reader over the three switches; an older `ur daemon` on Windows and Linux.
- **The 25 sentences are in English alone,** as about 1,670 others of the localizations store were on 2026-12-29. They are translated with those.
- **Measured, and worth repeating with each new model:** whether the text in every session helps it (60.7a). Only two models of Codex were.

## Known of `ur`'s commands

Found while the help was written, by reading the code. The texts say what happens now. Nothing here is fixed yet.

- **A wait of an agent's command ends after 30 seconds** at a terminal (`ur agents wait`, `ur jobs wait`), though the tool waits 10 minutes. The method `harness.command` has the bound of any request.
- **`ur memory note`, `ur agents summary` and `ur agents close`** are for an agent of ur's own Harness. From Codex's or Claude Code's shell the first is refused, and the others may act for an agent with a made-up name.
- **`ur support ls` and `ur support read`** at a person's own terminal fail, since they ask for an agent's name. `ur support` and `ur support show` are a person's.
- **`--network`:** `ur mail`, `ur keys`, `ur record` and most of `ur admin` don't read the folder's `.ur`, as the others do. `ur history` has no `--network`.
- **Options that change nothing:** `--everywhere` of `ur find` (a terminal looks everywhere), `--leaked` and `--since` of `ur admin delegations` without `revoke`, `--restart=now` of `ur update` outside a Linux release. `--ssh-key` of `ur record verify` and `--cursor` of `ur search` are always refused, and say why.
- **`ur admin directory` with one of `--keep` and `--searchable`** sets the other to no limit.
- **`ur import`** answers a bad `--idle`, `--budget`, `--env`, `--on` or `--off` with "invalid import tree", which names none of them.
- **`ur git push --force` and `--delete`** are for git hosts outside, which only agents reach. In a terminal they are always refused.
- **`ur directory runs`** asks and changes nothing with `auto` and `prompt`, since runs aren't announced to a Team yet. `ur directory ls --kind=service` lists computers without a service too, and `ur directory requests` prints a role as a number.
- **Several messages still say "daemon"** where `ur` would do: mail, sockets, shares and bridges that keep it running.
- **`ur install agy`** is refused in this release (`Ingest.InstallHarnesses`), though Antigravity is one of the four tools that `ur` is given to first.

## What isn't there

- **Practice tasks** (60.5) are built and have run on fakes alone. They wait for an enclave provider that runs templates.
- **A first look in the library at the start of a run.** The library's own gain was within what chance explains, so nothing is added to a prompt unasked (60.7).
- **The library in an enclave and on ur.io's page.** Agents there find the person's skills and ours.
- **`/evs/mail` in our own agents' shell.** They read mail with their mail tools.
- **`chmod` in a Git folder,** and starting programs of the computer, which is the rule (61.8).
