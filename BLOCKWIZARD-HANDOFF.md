# Handoff to the implementation developer: Block Wizard, Burner's cleanup flow

*2026-12-10. For the developers who build mail's receivers, the burner and its screens in the apps, and mail's sending. The design is entry 19 of [DESIGN-SECOND-PASS.md](DESIGN-SECOND-PASS.md#19-block-wizard-clean-up-burners-inbox-one-sender-at-a-time-co-110). It adds DESIGN.md §15.9.2 and changes DESIGN.md §8.5, §15.2, §15.5, §15.7, §15.9 to §15.13, §15.15 to §15.17, §16.5, §16.6, §16.13, §18.5 and Appendices A and B, DESIGN-COMPUTE.md's owner statements and Appendix F, Appendix K, and DESIGN-UI.md's owner statements and Burner screens. It is built in the second pass, after version 0 and after entry 18, not before the merge. No code has changed. The end-to-end tests are the integration test developer's: [BLOCKWIZARD-E2E-HANDOFF.md](BLOCKWIZARD-E2E-HANDOFF.md).*

## What was decided

On 2026-12-10 the owner asked for a cleanup flow in Burner, "a progress carousel of emails it thinks are spam or email lists", that "asks the user to approve or unsubscribe and block each sender", where "the decisions get recorded in the spam detector", and said "we need to send unsubscribes as an automatic reply in the background" and "we want to bounce (never receive) any sender that is on the block list" (CO-110). Re-sending it the same day, the owner added the name: call it "Block Wizard" (CO-110, UI-53).

Asked whether blocking a person, as opposed to a list, a company or spam, should bounce too, given that no large mail provider bounces a person's own block, the owner chose "Bounce everyone", whose option read: "Your rule as given: every block, people included, is refused with the same neutral text, and the sender's own server tells them it wasn't delivered." (CO-111, Q-BW-1). The recommended answer, "Quiet for people (Recommended)", was not taken. The other seventeen questions, Q-BW-2 to Q-BW-18, are peer review's, each answered with its recommendation (a).

What the design does with that ([§15.9.2](DESIGN-SECOND-PASS.md#to-become-designmd-1592)):
- **The flow.** Only the person opens it, from Mail tools (B18) or Spam (B20). A batch holds up to 12 senders from the device's own index, the inboxes' last 60 days, the most mail with the least read first. The actions are Keep, Unsubscribe and block, Block and Later, and nothing takes effect before Done (B24). A batch left open waits in `bw/` (D-BW-1, D-BW-16). Mail the person needs never shows on a card: people they write to, contacts, the network's members, one-time codes, receipts, bills, statements, deliveries and security alerts (D-BW-12).
- **Keys.** A block names a List-Id, an exact From address, or, for spam alone, a domain under limits. Never a display name, an unaligned `d=`, an envelope sender, a domain of the person's own network or a public mailbox domain (D-BW-3).
- **Refusal at the receiver.** The person's own receiver refuses inside the SMTP session with `550 5.7.1 Delivery not authorized, message refused`. It checks the envelope sender at RCPT, and the header From and the List-Id at the message's last byte. A null reverse-path is never refused. `250` comes only after the checks, and accepted mail is never bounced (D-BW-2). While any mailbox in a transaction holds a block set, the transaction carries that one mailbox, and other mailboxes get `452 4.5.3` (D-BW-4).
- **Where it lives.** The decisions are `bw/<h>/<name>` in the mailbox (`MailBlockDecision`). The block key is `vault/<h>/<block-key>` (`MailBlockKey`). For the receivers, `block.json` (`MailBlockSet`) sits in a `secret` repo of the member and holds keyed tags, `Trunc128(HMAC-SHA-256(key, kind || 0x00 || value))`, padded and sealed again to the receivers' ReaderKeys. It is shared by `EvsShare` with each receiver that isn't the member's (D-BW-5).
- **Mail in between.** Mail accepted before a receiver holds the block is filed in Trash at ingest, labelled Blocked, unread and unnotified, and never bounced after acceptance (D-BW-6).
- **Unsubscribes.** A sender is unsubscribed from only if it is list mail received before, not spam, with DMARC passing and one List-Unsubscribe under an aligned DKIM signature that covers it (D-BW-7). The one-click form is one `POST` through an exit, with no cookies or redirects, retried for 48 hours (D-BW-8). Otherwise it is a plain-text automatic reply from the exact address, to the URI's one address (D-BW-9).
- **The spam detector.** The decisions form a layer per sender key above the filter. Keep trains not spam, and Block on a Spam card trains spam. The detector never trains on its own guesses, and nothing goes across people (D-BW-10). Wrong blocks and misses are counted apart, on the person's devices only (D-BW-11).
- **A person's block** is refused as any block is, and B26 says so first: "Their mail will be refused, and they'll be told it wasn't delivered." (D-BW-13, decided; CO-111).
- **Agents.** No MCP tool decides, blocks, unblocks or unsubscribes, and MCP's evs tools refuse `bw/` as they refuse `rcpt/` (D-BW-14).
- **Unblock** takes effect at once. For a list, it comes with the note that lists drop addresses that bounced, and the list's subscribe link (D-BW-15).

## Read first

1. Entry 19's Summary and "When it lands".
2. [To become DESIGN.md §15.9.2](DESIGN-SECOND-PASS.md#to-become-designmd-1592), the whole body. In order it covers the scope, what the person sees, which senders, a sender's key, refusing at the receiver, where the block list lives, taking effect, mail accepted before, unsubscribing, the spam detector, a person, unblocking, agents, and who sees what.
3. The entry's items 14, 15 and 17: D-BW-1 to D-BW-16, Q-BW-1 to Q-BW-18 and the risks.
4. The items that change the text you build from: 4 and 5 (§15.5's session), 6 to 8 (§15.7's layout and the index), 9 and 10 (§15.9), 12 (§15.10), 19 to 21 (MCP) and 22 (§18.5's `SidecarMail`).
5. The entry's DESIGN-UI.md items: B12, B18 to B20, and the new B23 to B26.
6. Appendix K's K-132 to K-135, and the entry's Tests, BW-1 to BW-16. These are the end-to-end tests your code has to pass.

## Build this

| # | What | In the design | In the code |
|---|---|---|---|
| 1 | The records and paths: `MailBlockDecision`, `MailBlockKey` and `MailBlockSet`; `bw/<h>/<name>`, whose name is the lowercase base32 of SHA-256(kind ‖ 0x00 ‖ value), as `rcpt/`'s is; and `vault/<h>/<block-key>`, created only if absent. `bw/` is kept out of the search index | D-BW-5; items 6 to 8 | `protocol/mail.proto`; `mail_paths.go`; `mail_vault.go`; `mail_approved.go` for the name's form; `mail_index_build.go` and `evs_index_document.go` for the index |
| 2 | The block set: tags padded to the next power of two (at least 64); sealed again to the receivers' ReaderKeys; the member's `secret` repo shared by `EvsShare` with each receiver that isn't theirs, following the receivers `GetReceiverCoverage` names; a new key and set when a receiver leaves; at most 5,000 blocks | D-BW-5, D-BW-16; item 2 (§8.5) | beside `mail_receiver_keys.go`; `mail_coverage.go` |
| 3 | The receiver's refusals: at RCPT, the envelope sender's address, its domain and each parent down to two labels; at the last byte, before the evidence is sealed, the header From and the List-Id, with the deposit's reader ended as an aborted DATA's; the fixed `550 5.7.1` text; a null reverse-path never refused; one mailbox per transaction (`452 4.5.3`); the sets held in memory and reloaded on `EVS_HEAD_CHANGED` | D-BW-2, D-BW-4; items 4 and 5 (§15.5) | `mail_session.go`'s `Rcpt` and `Data`; `mail_deposit.go`; `mail_receiver.go` |
| 4 | Ingest: mail a `bw/` block covers, accepted before a receiver held it, goes to Trash, labelled Blocked, unread and unnotified | D-BW-6 | `mail_ingest.go`; `mail_label.go` |
| 5 | The batch: candidates from the device's index (60 days, Inbox and Spam, 3 or more messages, list mail or spam), the score, the protected senders, grouping by key, the domain key's limits, and the list of public mailbox domains the app ships | D-BW-1, D-BW-3, D-BW-12 | the core's `MailClient` (`mail_client.go`), over the index's `IndexEntry` (`protocol/mail.proto`) |
| 6 | The sdk: `GetBlockBatch`, `DecideBlock`, `FinishBlockBatch`, `GetBlockHistory`, `Unblock` and `BlockSender`, with `SidecarBlockCard`, `SidecarBlockBatch`, `SidecarBlockHistory` and `SidecarBlockEntry` | item 22 (§18.5); D-BW-16 | `sdk/sidecar_mail.go` |
| 7 | The spam detector's layer: decisions per sender key above the filter; training from Keep and from Block on a Spam card, at most the newest 20 messages; the counts of wrong blocks and misses, kept on the device | D-BW-10, D-BW-11; item 9 | `mail_spam.go` (`MailSpamScorer.Teach`); `mail_spam_model.go` |
| 8 | One-click unsubscribe: the six gates; one `POST` through an exit, pinned to a public unicast address; no cookie, `Authorization`, `Referer` or `Origin`; `User-Agent: ur-unsubscribe/<version>`; no redirect; at most 64 KiB in 20 seconds; retries for 48 hours, each through another exit; a claim that lapses after 10 minutes | D-BW-7, D-BW-8, D-BW-16 | `fetch_egress.go` and `fetch_egress_connect.go` (DESIGN-COMPUTE.md §22.4's fetch) |
| 9 | The screens: B23, the card; B24, the summary; B25, the history; B26, Block sender's sheet; and the changes to B12, B18, B19 and B20 | UI-53; the entry's DESIGN-UI.md items | each app repo's Burner screens, over the sdk |
| 10 | Unsubscribe by mail: the plain-text automatic reply from the exact address to the URI's one address, never to From or Reply-To; through §15.10's outbox under an `effect_key` derived from the decision; no `rcpt/` record; at most 7 days in the outbox | D-BW-9; item 12 (§15.10) | `mail_outbox.go`; `mail_send.go` |
| 11 | MCP: every evs tool, search tool and `ur://evs` resource refuses a mailbox's `bw/` family, and listings omit it | D-BW-14; items 19 to 21 | `mcp/guard.go`, beside its `rcpt/` rule; `mcp/tools_evs.go` |

All of it is the second pass, built after entry 18. It comes in three steps, as §15.17's phasing (item 18) gives them:
1. On M7's receivers: items 1 to 4. Item 11 comes with them, since `bw/` must never be open to an agent.
2. On M8's burner and apps: items 5 to 9.
3. On M9's sending: item 10.

BW-1 to BW-16 then pass, in wave 8 after GPLAN.

## What follows the current documents until the fold

- DESIGN.md, DESIGN-COMPUTE.md and DESIGN-UI.md stay as they are until the second pass folds entry 19. Build from the entry. Where they disagree, the entry governs these parts alone:
  - §15.5's "Accepted mail never bounces, and no authentication result refuses it": a block now refuses in the session, before `250`;
  - §15.5's `452 4.5.3`, which gains the one-mailbox rule;
  - §15.7's layout and index exclusions, which gain `bw/` and the block key;
  - §16.5, §16.6 and D-MCP-17, which gain `bw/`.
- Everything else follows the current documents: receiving, deposits and sealed evidence, the spam filter, sending and MCP's other refusals.
- Entry 19 builds on entry 11's text (§15.9.1, B22, `GetMailRecords`), so entry 11 lands first.

## What waits, and on whom

- **K-132.** A batch's choices wait for the person's Done. Nothing acts on open records.
- **K-133.** An unsubscribe by mail waits up to 7 days in the outbox for one of the person's computers. After that it fails, shown in the history, and the block holds.
- **K-134.** A one-click request is retried for 48 hours while the list's server fails. After that it fails, shown in the history, and the block holds.
- **K-135.** A receiver that hasn't loaded the newest block set receives as before. Readers file what a newer block covers in Trash.

## Rules that are easy to miss

- **Refuse in the session, never after.** No `250` before the checks. Never bounce accepted mail: what slips in goes to Trash.
- **One text for every block.** `550 5.7.1 Delivery not authorized, message refused`, a person's block included. It names neither the person nor the reason, and nothing logs a sender.
- **Never refuse a null reverse-path.** Refusing it bounces nothing, and it may carry a notice about the person's own mail.
- **One mailbox per transaction** while any mailbox in it holds a block set. A group inbox counts as a mailbox of its own. One mailbox's several addresses share one set.
- **No server sees a sender.** Only keyed tags leave the person's devices, padded and sealed to the receivers. The block key is a vault file, and `bw/` names are hashes.
- **A new key when a receiver leaves,** so a departed receiver's copy matches nothing.
- **Every gate, or no unsubscribe.** Spam is blocked, never unsubscribed. An `https` link without List-Unsubscribe-Post is never opened for the person.
- **One-click goes through an exit,** never from the person's address, with no cookie or redirect.
- **Unsubscribing by mail writes no `rcpt/` record,** and never goes to From or Reply-To.
- **Only the person's decisions train the detector.** Unsubscribe and block, and Block on a List or Other card, train nothing. No count or label leaves the device.
- **Nothing before Done, and no prompt to open it.** No notification, badge or prompt asks the person to clean up.
