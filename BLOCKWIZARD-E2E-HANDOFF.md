# Handoff to the integration test developer: Block Wizard, Burner's cleanup flow

*2026-12-10. For the developer who writes INTEGRATION.md section 10's tests in `server/sidecare2e`. Sixteen tests joined: BW-1 to BW-16. No existing test changed. The design is entry 19 of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md#19-block-wizard-clean-up-burners-inbox-one-sender-at-a-time-co-110), whose Tests section holds every test's text. The implementation developer's note is [BLOCKWIZARD-HANDOFF.md](BLOCKWIZARD-HANDOFF.md).*

## What changed

- The owner asked for Block Wizard (CO-110, UI-53): a cleanup flow in Burner, "a progress carousel of emails it thinks are spam or email lists", with unsubscribes sent "as an automatic reply in the background" and "bounce (never receive) any sender that is on the block list".
- The owner chose that a person's block bounces too (CO-111): "Bounce everyone", whose option read "Your rule as given: every block, people included, is refused with the same neutral text, and the sender's own server tells them it wasn't delivered."
- So every BW test gates the second pass, and none gates version 0. Wave 8 orders them last, after GPLAN. Their milestones are M7's receivers (BW-2, BW-3, BW-4, BW-6, BW-7), M9's sending (BW-9), and M8's burner and apps (the other ten).
- Section 10 now plans 439 tests: 177 P0, 246 P1 and 16 P2. Version 0's gate stays at 159 tests. The `stack` leg-runs come to 748, from 708, at most 98 hours. BW-2 adds a live leg, and no test adds a device leg.
- BW-1, BW-2, BW-3, BW-4, BW-6, BW-8, BW-10 and BW-13 are P0. Each guards what a person trusts the wizard for:
  - nothing happens before Done;
  - a block refuses in the session and never another person's mail;
  - no server learns a sender;
  - an unsubscribe goes only where it is safe;
  - mail the person needs is never offered.
- BW-12, the counts of wrong blocks and misses, is P2.

## The tests

| Test | What it proves | It needs |
|---|---|---|
| [BW-1](DESIGN-SECOND-PASS.md#bw-1) | The person starts it; a batch of 12, most mail and least read first; choices change freely; nothing is sent, written or refused before Done; an open batch finishes on another device | dana's phone and laptop; 30 senders over 60 days (14 lists, 9 spammers, 7 people); a fake list server for each list |
| [BW-2](DESIGN-SECOND-PASS.md#bw-2) | A blocked sender is refused at RCPT with `550 5.7.1`, and its own server bounces it; a null reverse-path is never refused | the scripted MX world; a blocked spam domain and a blocked shop address; Gmail and Outlook test accounts for the live leg |
| [BW-3](DESIGN-SECOND-PASS.md#bw-3) | A blocked list is refused at the message's last byte with nothing committed; other mailboxes get `452 4.5.3` and arrive in a later transaction | two members of a Team on `team_mail: indexers`; a list mailing both in one transaction from its bounce domain |
| [BW-4](DESIGN-SECOND-PASS.md#bw-4) | One person's block never refuses another's mail, on shared indexers or a group inbox | three members of a Team with two `tag:mail` indexers and a group inbox |
| [BW-5](DESIGN-SECOND-PASS.md#bw-5) | A block names one list, one address or a spam domain, never a public mailbox domain or a display name | a list whose From changes; spammers at one domain and at a public mailbox domain; a display name copying a bank's |
| [BW-6](DESIGN-SECOND-PASS.md#bw-6) | The readable list stays on the person's devices; receivers hold padded keyed tags; no server, other member or audit reader learns a sender | 20 blocks; the recorder at evs, api and mxedge; another member with a sidecar; a Team audit reader |
| [BW-7](DESIGN-SECOND-PASS.md#bw-7) | Every receiver loads the newest set; a departed receiver's copy matches nothing; mail accepted in between goes to Trash, labelled Blocked | a Team with two `tag:mail` indexers, one taken offline, and the network's indexer enclave |
| [BW-8](DESIGN-SECOND-PASS.md#bw-8) | One-click: one `POST` through an exit, no cookie or redirect, retried for 48 hours through other exits | three fake list servers (200, 503 for 30 hours, 302); an exit whose traffic the test reads; the laptop off |
| [BW-9](DESIGN-SECOND-PASS.md#bw-9) | By mail: a plain-text automatic reply from the exact address to the URI's one address, never From, Reply-To or `cc`; no `rcpt/` record | a list with one `mailto:` URI holding `subject` and `cc`; a fake list's mail server; the laptop as prover host |
| [BW-10](DESIGN-SECOND-PASS.md#bw-10) | Spam and lists that fail a gate get Block only, and the card says why | a spammer with List-Unsubscribe; lists failing each gate; a list with only an `https` page |
| [BW-11](DESIGN-SECOND-PASS.md#bw-11) | The detector learns each decision per sender, never from its own guesses; a forged kept sender gains nothing | the mailbox's filter and a chosen spam model (ScriptedModel); a forged copy of a kept newsletter |
| [BW-12](DESIGN-SECOND-PASS.md#bw-12) | Wrong blocks and misses are counted apart and never leave the device | 3 unblocks and a message moved out of Trash's Blocked in a month; a recorder at the servers |
| [BW-13](DESIGN-SECOND-PASS.md#bw-13) | Mail the person needs never shows on a card | contacts readable; a bank's statements and newsletter from one domain; receipts; a sign-in code sender; a colleague she replied to |
| [BW-14](DESIGN-SECOND-PASS.md#bw-14) | Unblock at once; the list's note on subscribing again, with its List-Subscribe link | a list that dropped her after two bounces and carried List-Subscribe |
| [BW-15](DESIGN-SECOND-PASS.md#bw-15) | A person's block is refused as a list's, with the same text, and B26 says first that they'll be told | a person writing from a personal address; a shop's list |
| [BW-16](DESIGN-SECOND-PASS.md#bw-16) | No agent blocks, unblocks or unsubscribes; MCP's evs tools refuse and omit `bw/` | an agent in the Harness with an `EvsShare` of the mailbox, after a message tells it to block (ScriptedModel) |

## The changed tests

None. No test already in INTEGRATION.md changed.

## patch29, and how to render it

- `patch29_bw.py` goes into e2e-plan when the entry is folded. It runs only after `patch28_gplan.py`, whose words it anchors on, and so after patches 14 to 28 in order.
- On a copy: apply patches 14 to 28, then run `python3 patch29_bw.py --into DIR`, then `render.py` and `check.py` in DIR.
- It refuses to run before patch28, a second time, or without `--into`, and in each case writes nothing.
- It adds `specs20.txt`, the first free specs file after patch28's `specs19.txt`, and puts BW-12 on the P2 list.
- CO-111 stays outside the check's universe, as CO-101, CO-106, CO-107 and CO-109 do. BW-15 cites CO-110.
- Never run e2e-plan's `insert.py`.
- Until the fold, build the tests from the entry's Tests section. Its text is what the patch renders.

## What the harness needs (section 10.8)

[INTEGRATION-SECOND-PASS.md](INTEGRATION-SECOND-PASS.md#4-what-the-harness-needs) lists these for BW-1 to BW-16. The new ones are marked as it marks them.
- **A scripted MX world** (new). It holds a transaction open from RCPT to the final dot or the last `BDAT` chunk, and records every reply.
- **Fake list servers** (new). They answer one-click POSTs with successes, redirects, failures and oversized answers. One of them is a list's mail server for unsubscribes by mail.
- **An exit of the network** whose traffic a test reads.
- **A recorder at evs, api and mxedge.**
- **A live leg** before each release: Gmail and Outlook test accounts send to an address Dana blocked, and the bounce must reach them.
- ScriptedModel, for BW-11 and BW-16.

## Rules

- **Refusals are asserted on the wire.** Check the reply code and its fixed text at RCPT or the message's end, and that no deposit committed. A refusal never shows up as a bounce from the receiver.
- **Nothing before Done.** Assert that no fake list server got a request, no block set was written and no mail was refused before Done.
- **No server learns a sender.** Assert that evs, api and mxedge recorded no sender, key, tag or decision in plaintext, and saw only what §15.9.2's "Who sees what" lists for them.
- **One-click goes through an exit.** Assert that the fake list server saw the exit's address, never the device's, with no cookie, `Authorization`, `Referer` or `Origin`, and that no redirect was followed.
- **No agent acts.** Assert that MCP refused every `bw/` path and that no decision, block or unsubscribe came from the Harness.
- **The live leg uses test accounts only.** Gmail and Outlook test accounts send to a test member's blocked address, before each release.
- **The gate.** BW-1 to BW-16 gate the second pass, in wave 8 after GPLAN. None gates version 0.
