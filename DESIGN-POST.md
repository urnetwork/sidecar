# Design notes for the next iteration

What to design and build after the first release. Written on 2 January 2027, when the work for the first release ended.

**Nothing here holds the first release, and nothing here governs a build.** When an entry is taken up, its full design goes into [DESIGN.md](DESIGN.md), [DESIGN-COMPUTE.md](DESIGN-COMPUTE.md) or [DESIGN-UI.md](DESIGN-UI.md) with its code, and the entry here becomes a line that says where it went.

## How to read an entry

- **Status** says whose word it is. *Decided* is the owner's own answer. *Planned* stands in the design already, as coming later. *Proposed* is a note from building the first release: nobody has decided it.
- **Today** is what a person meets in the first release.
- **Open** is what has to be decided before anyone builds.

Before an entry is started, look at the code first. Much of what was once noted for later was built before the release after all.

**Not in this file:** small repairs, and findings on security that aren't mended yet. Those stay out of public branches.

## Contents

| # | Entry | Status |
|---|---|---|
| 1 | [The page "Language and time"](#1-the-page-language-and-time) | decided |
| 2 | [A restore asks what to keep](#2-a-restore-asks-what-to-keep) | decided |
| 3 | [A way out after a lost key store](#3-a-way-out-after-a-lost-key-store) | decided |
| 4 | [Git history moves and comes back](#4-git-history-moves-and-comes-back) | decided |
| 5 | [A Team's own mail servers](#5-a-teams-own-mail-servers) | decided |
| 6 | [Storage in an enclave at Amazon outlives its image](#6-storage-in-an-enclave-at-amazon-outlives-its-image) | planned |
| 7 | [Local models on ur.io, and a faster engine](#7-local-models-on-urio-and-a-faster-engine) | decided |
| 8 | [A Go app signs its own connections](#8-a-go-app-signs-its-own-connections) | planned |
| 9 | [Long logs read faster](#9-long-logs-read-faster) | planned |
| 10 | [A smaller proof for sent mail](#10-a-smaller-proof-for-sent-mail) | planned in part |
| 11 | [Approved recipients on a paired computer](#11-approved-recipients-on-a-paired-computer) | proposed |
| 12 | [Very many agents on one device](#12-very-many-agents-on-one-device) | proposed |
| 13 | [Helpers on another device after a restart](#13-helpers-on-another-device-after-a-restart) | proposed |
| 14 | [A device list for large networks](#14-a-device-list-for-large-networks) | proposed |
| 15 | [Room in ur.io's page program](#15-room-in-urios-page-program) | proposed |
| 16 | [The last measurements of the skills check](#16-the-last-measurements-of-the-skills-check) | decided |
| 17 | [Notices that reach a closed phone](#17-notices-that-reach-a-closed-phone) | proposed |

Entries 1 to 5 change what a person can do by themselves, so they come first. Entries 9, 12 and 14 matter more with each large network that joins.

## 1. The page "Language and time"

**Status.** Decided ([DESIGN-THIRD-PASS.md, entry 22](DESIGN-THIRD-PASS.md#22-the-networks-language-and-time-zone-co-265)). The time zone is built, with `ur timezone`. The language, `ur language` and the page aren't.

**Today.** A network takes its time zone from its first device. Somebody with only an app can't change it, and nobody can set a language.

**To build.** The language first, then the page in the settings of every app, for the Owners and Admins. It uses one view controller in the sdk.

**Open.** Whether the time zone's half goes into the first release after all. The rule that each app alone can use all of Sidecar ([owner decision 1423](DESIGN.md#od-1423)) speaks for it.

## 2. A restore asks what to keep

**Status.** Decided on 2 January 2027: "Yes, after the release (Recommended)".

**Today.** A restore from an export removes every old device as lost. Bot then doesn't use the notes that those devices wrote, and settings that the person had loosened are strict again.

**To build.** The restore asks whether to keep the old devices' notes and settings, in the words and with the limits of an ordinary removal (DESIGN-UI.md, D-UI-100 and D-UI-109). ur.io needs the keeping itself first, which its page doesn't have.

**Open.** Whether the question comes for each device or once for all. A restore can remove many, and the person may not remember each.

## 3. A way out after a lost key store

**Status.** Decided on 2 January 2027: "Yes, after the release (Recommended)". Found by reading the code. Nobody has met it.

**Today.** A computer has lost its key store, and its `sidecar.json` no longer names the network, but the network's locked keys are still on the disk. The app says that the computer isn't set up, and setting it up fails. `ur` has no way on either.

**To build.** The apps and `ur` see the locked keys and lead to the page for lost keys, where the person enters a recovery code or starts over.

**Tests.** Each desktop app and `ur` start from exactly this state, and the person gets through by the page alone.

## 4. Git history moves and comes back

**Status.** Decided ([owner decision 1744](DESIGN.md#od-1744)): the first release says that it can't.

**Today.** Two cases work on no device: merging a git repository that changed in both storages, and bringing a repository's history back from an export. The repository stays where it is, nothing is lost, and everything else goes on. An export's git file opens with `git clone`.

**To build.** The code for a computer that runs `ur` is there and has never run end to end. What is missing is the wiring, and an answer for the devices that have no git: phones and ur.io.

**Open.**

- Whether a phone hands the work to one of the person's computers, or the merge is done without git.
- What a person sees where both sides changed the same branch.

## 5. A Team's own mail servers

**Status.** Decided on 31 December 2026: "After the release (Recommended)".

**Today.** Mail for a Team's own domain comes in through our mail edge. The server can already name the Team's own servers in its place (`POST` and `DELETE /mail/direct-mx`). No app and no command of `ur` offers it.

**To build.** The setting on the Team's mail page in every app, a command in `ur`, and the tests of each app alone (MAIL-8).

**Open.** What the page shows when a Team's server stops answering, and who is told.

## 6. Storage in an enclave at Amazon outlives its image

**Status.** Planned, noted as the first of its kind when the owner decided that the storage may be there ([owner decision 1633](DESIGN.md#od-1633)).

**Today.** An enclave's admission and its image end on a day. At Google a running enclave goes over to a newer image with the person's yes. At Amazon it can't. The storage has to be moved out by that day, or it is lost for good. The app says so before the yes and again from 30 days ahead.

**To build.** A way to take the storage out after that day, with the person's own devices as the only ones that can open it.

**Open.** Whether a recovery code may open it too. Today it doesn't help there ([owner decision 1632](DESIGN.md#od-1632)).

## 7. Local models on ur.io, and a faster engine

**Status.** Decided, for a version after the first release. It has its own documents, and they govern:

- [DESIGN-THIRD-PASS.md, entry 12](DESIGN-THIRD-PASS.md#12-local-models-on-urio-by-our-own-engine-co-275): our own engine in the browser. A trial in real browsers comes first.
- [ENGINE-NEXT.md](ENGINE-NEXT.md): what can make the engine faster, smaller and more parallel, each item tried alone.

## 8. A Go app signs its own connections

**Status.** Planned ([owner decision 1399](DESIGN.md#od-1399); DESIGN-COMPUTE.md §58.6).

**Today.** A Go app signs its own file reads and writes. Its connections on ur.net are signed by the person's device. Both devices' logs name the app.

**To build.** The app's own signature for what it opens and listens to on ur.net, and for its files where another device holds the store. The rule stays: a Go app acts as itself, never as the person.

## 9. Long logs read faster

**Status.** Planned ([owner decision 1333](DESIGN.md#od-1333), taken by the lead). The third part of that decision, devices without a full copy that follow what a store dropped, is built.

**Today.** A very long log is read and checked from its start. That takes long in an old or busy network.

**To build.** Reading that goes on from the last place the device verified, and a chain of the policy's signed records, so that the rules in force can be checked without everything between. Drafts of both exist on branches and were never compiled.

**Open.** What a person sees when the chain and what a device verified before disagree. The device must stop and say so, and never pick one.

## 10. A smaller proof for sent mail

**Status.** The first part is planned ([owner decision 1254](DESIGN.md#od-1254)), the second is proposed.

**Today.** A mail to a server that doesn't take mail in pieces uploads about 200 bytes of proof for each byte of its text: 22.9 MB for a mail of 99 KB, as measured. On a phone's connection that is slow and uses up data.

**To build.**

1. Finding the DKIM lines by a keyed hash, which saves about a sixth of the work.
2. An interactive proof with the mail edge, which by our estimate needs about a sixteenth of the upload. It is a new proof format.

**Open.** Whether the second is worth a new format. First count how much mail goes to such servers, without noting whose it is.

## 11. Approved recipients on a paired computer

**Status.** Proposed. It completes [owner decision 1750](DESIGN.md#od-1750).

**Today.** A yes to an agent's mail also approves who is new on it, and the card says so. A computer that sends through a paired device keeps no such record, so its agents ask for every mail to somebody outside. Its card promises nothing else.

**To build.** The device that holds the mail writes the record, once it has checked the person's signed decision itself.

**Open.** The asking computer's own unlock leaves nothing behind ([owner decision 1151](DESIGN.md#od-1151)). Should the card on that computer offer "approve on your phone" where the person wants it remembered?

## 12. Very many agents on one device

**Status.** Proposed. Three parts stand as not built in DESIGN-COMPUTE.md §53.4, §53.5 and §53.7.

**Today.** Nothing fails, and it gets slower. In one measured run, 486 agent runs in under four minutes wrote to the same place in the person's vault, up to 53 at once. Half of those writes took over 448 ms, where one alone takes about 20 ms. Starting 500 helpers took 198 s, since they start one after another.

**To build.**

1. A device sends its own writes to one place one after another, or several in one.
2. Helpers start side by side where nothing orders them.
3. A checkout on several threads, one limit for the scans of all agents, and one fetch of a ref shared by all who ask.

**Tests.** MANY-13, 200 agents on one desktop for 10 minutes, on a machine of its own. The first item is the write path of every app, so all storage tests run again with it.

## 13. Helpers on another device after a restart

**Status.** Proposed. Found by reading the code.

**Today.** An agent has a helper working on another device, and its own device restarts. The helper ends. The agent doesn't seem to be told, so its chat can wait for an answer that won't come. The helper's work so far stands in the helper's own chat.

**To build.** On reopening, the agent is told once which helpers ended and where their work is.

**Open.** Whether the helper should go on by itself for a while, so that a short restart costs nothing.

## 14. A device list for large networks

**Status.** Proposed.

**Today.** A network may have as many devices as it likes. Above 100 devices that signed in during the last 14 days, the apps show no list of the network's devices at all.

**To build.** A list in pages, with search by name, person and tag. The server sends a page when it is asked for, and no change of one device is sent to all others.

**Open.** What the first page shows: the person's own devices, or those that were used last.

## 15. Room in ur.io's page program

**Status.** Proposed.

**Today.** The larger of ur.io's two programs is 199.2 MB, and its limit is 200 MB ([owner decision 1492](DESIGN.md#od-1492)). So the next large feature doesn't fit. The browser also compiles the program anew at each open. On an old, busy computer that took 0.5 s in Chromium and 4 s in Firefox.

**To build.**

1. Load parts only when a page needs them. The split into two programs was the first step.
2. Let the browser keep the compiled program, while a wrong byte still never runs. `WebAssembly.compileStreaming` with a pinned checksum could do both. To be shown in Chromium, Firefox and Safari first.

**Open.** Which features belong in the second part. That decides what works before it has loaded.

## 16. The last measurements of the skills check

**Status.** Decided ([owner decision 1402](DESIGN.md#od-1402)): after the release.

**To do.** The four pairs that are left, two with Codex and two with our own Harness, and the new description of the skill for models. They cost money and need keys, so the owner starts them. The rule stays: one pair first, with its cost reported, before the others run.

## 17. Notices that reach a closed phone

**Status.** Proposed.

**Today.** A closed phone is woken for an approval and for new mail. It isn't woken when an agent's result didn't pass its review and waits on another device, or when a program finished on another device. Both are told in an open app, and on the device where they happened.

**To build.** The device that holds the result files the question with the person's other approvals and takes the answer from there. Then the phone's notices find it without a change of their own. A program's finish needs a mark that a phone may read, and only for those who asked to be told. The wake itself names nothing: no program, no sender and no text.

**Open.** Whether a finish is worth a wake at all, since each costs the phone's battery and its daily allowance.
