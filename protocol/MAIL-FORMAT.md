# The mail formats

§15.5, §15.7 and §15.8 name these formats, and only `MailIngress`, `MailAuthEvidence` and `AuthLimits` have a fence. This note, with `mail.proto`, gives the rest their bytes under the answers to plan-MAIL-format-bytes and plan-SMTP-wire-gaps#4, with the readings of mail-proto-format-readings accepted. `testdata/mail/vectors.yml` pins them, and `design-records` folds them into §15 for M7's entry review. Nothing here is frozen: a format's bytes freeze at its milestone's exit review (§23.8). Where this note and DESIGN.md part, DESIGN.md wins.

Every value here but `MailIngress` and `MailHint` is sealed under §11, so none needs a §2.8 row. The device role parses none of it, so it lives in `protocol`, never `protocol/bridge`.

## Encoding

- **Messages.** A value is a proto3 message of `mail.proto`, written with `proto.MarshalOptions{Deterministic: true}`. No message holds a map or a oneof, so an encoding depends on no leg and no run. Fields a reader cannot name stay in what it rewrites (§16.8).
- **Numbers.** A message with a `version`, which here means `MailDeposit` and §15.5's `MailIngress` and `MailAuthEvidence`, holds 1 in this format, and a reader refuses one whose `version` it does not know, 0 included. The other files carry none, as plan-MAIL-format-bytes writes them. Times are ms since the epoch, whatever the field's name. An id is 16 B, a SHA-256 or `effect_key` 32 B.
- **Sender-controlled text.** A `string` field holds valid UTF-8, and `proto.Marshal` fails on anything else, which must never decide whether mail is taken. So each value a sender controls has a stated way in:
  - `MailDeposit.mail_from` is `bytes`, as received.
  - `MailIngress.ehlo_name`, a `string` by §15.5's fence, is cleared when it is not valid UTF-8 or passes 255 B, because a cut argument would claim a name the sender did not give.
  - An evidence identifier or record that is not valid UTF-8 is left empty or out. It never verified, so its verdict stands without it.
  - Any other `string` taken from a message, `IndexEntry`'s text fields and `MailReverseAlias.original_sender` among them, has each invalid sequence replaced with U+FFFD before any cap applies.

## Paths

| Repo | Path | Body |
|---|---|---|
| `mailcfg` | `addr/<h>/<address>` | `MailAddress` |
| `mailcfg` | `burner/<h>/<blabel>` | `MailBurner` |
| mailbox | `vault/<h>/<entry_id>` | `VaultEntry` |
| mailbox | `vault/<h>/reverse-alias-key` | `MailReverseAliasKey` |
| mailbox, group | `m/<yyyymm>/<h>/<id>` | the raw RFC 5322 bytes plus ingest headers |
| mailbox | `r/<yyyymm>/<h>/<id>` | `MailGroupRef` |
| mailbox, group | `i/<yyyymm>/<n>` | `MailIndexSegment` |
| mailbox, group | `f/<yyyymm>/<n>` | `MailFlagSegment` |
| mailbox | `o/<h>/<effect_key>` | u32be(length) ‖ a `Signed` around `SmtpOutboxEntry` ‖ the message |
| mailbox | `or/<h>/<effect_key>` | `MailOutcomeRecord` |
| mailbox | `p/<sidecar_id>` | `MailProverRecord` |
| mailbox | `forward` | `MailForward` |
| mailbox | `ra/<h>/<token>` | `MailReverseAlias` |
| mailbox, group | `rcpt/<h>/<name>` | `MailRecipientApproval` |
| mailbox | `s/model` | `MailSpamModel` |
| mailbox | `s/inboxes` | `MailInboxPreferences` (QD-1727) |

- **`<h>`** is the two lowercase hex digits of the first byte of SHA-256 over the path's last name, as spelled below: 256 directories a family.
- **`<yyyymm>`** is the UTC year and month of the sealed receive time: `MailAuthEvidence.receive_time_millis`, else `MailIngress.receive_time_millis`, else, on a deposit with neither, the depositing push's signed `time_ms`. Every reader holds the same three values, so racing readers write one path. An `f/` op sits under the month of the message it names, so one month's `i/` and `f/` make a view of that month.
- **`<n>`** is decimal with no leading zero, from 0.
- **`<id>`, `<entry_id>`, `<sidecar_id>` and `<effect_key>`** are lowercase RFC 4648 base32 with no padding: 26 characters for an id and 52 for an `effect_key`. Hex would make an `effect_key` 64 B, past the "under 64 B" row of §11.7's name table that §15.7 sizes every family but `addr/` by.
- **`<address>`, `<blabel>` and `<token>`** are as the address spells them, lowercase. A `<token>` fits `r-<token>` in §15.8's 64 characters.
- **`<name>`** in `rcpt/` is the lowercase base32 of SHA-256(alias || 0x00 || recipient), 52 characters, the alias the sending From in its one form and the recipient lowercase (QD-1094).

## Bounds on `MailIngress` and `MailAuthEvidence`

`MailIngress` fits 1,024 B (plan-MAIL-format-bytes#7). The router's builder first holds `ip_listings` to the first 16 entries of at most 12 B, leaving a longer entry out, since a cut name would claim a category the feed did not give. If the message still passes 1,024 B, it drops `ptr_name`, since readers use the receiver's own PTR, and then `ip_listings` entries from the end, one at a time. It never drops `version`, `sender_ip`, `sender_port`, `sni`, `ehlo_name` or `receive_time_millis`. At every field's bound, with every number at its widest, a message with no listings takes 811 B and one with the 16 held listings and no `ptr_name` takes 779 B, so the order ends by its second step, and reaches the third only when a field is past its own bound.

`MailAuthEvidence` fits 8,192 B by §15.5's `evidence` row: keys and records go first, the last selected first, then whole `dkim` and `arc` entries from the end of the selection order, counted in `limits`. With all of those gone the rest always fits.

## `MailDeposit`

A deposit's sealed trailer (15.7), one per repo, holding that repo's recipients only, so BCC stays private across repos. The deposit id is the message id.

A deposit's plaintext is the message as received, then the encoded `MailDeposit`, then u32be of that encoding's length (plan-MAIL-deposit-shape), so a reader takes the trailer from the tail by a ranged read before the body. `MailAuthEvidence.message_sha256` names the message's bytes alone. To evs the whole plaintext is body, sealed under the deposit's object key, whose slot CONSUME and ERASE destroy, so the trailer needs no key of its own. How evs seals and slots that body is §11's (plan-EVS1-format-bytes).

A same-network deposit (D-MAIL-8) sets `version`, `mail_from` and `recipients` only, and its signature is the depositing push's (plan-MAIL-format-bytes#1). A receiver's deposit sets `receiver_sidecar_id` to itself, which ingest holds to the push's signer, and one with no `evidence` is "evidence unavailable". A direct-MX session has no router, so its receiver builds `ingress` itself (MAIL-M7-23), under the same bound and order.

Leaving those fields out earns nothing: a deposit takes `MAIL_TLS_MEMBER_SIGNED` only if the push's signer may send as the message's From (`mail:<alias>#send`, §15.10). Anything else without evidence is "evidence unavailable", so a receiver that drops `ingress` and `evidence` gets the weakest label, never the strongest.

A mailbox's deposit ref also takes §16.8's `read` receipts from readers that do not write. Ingest tells those by the depositor's role (§11.12), never by these bytes.

A merge's deposit (§11.12's mail row; question storage-plan-mail-merge-label) carries a message from another store's mailbox or group inbox: its plaintext's message is the source's `m/` file as stored, ingest headers and all, and its `MailDeposit` sets `version`, `merged`, the source's `IndexEntry` with `merged` itself false, and `recipients`, that row's `address` alone, none where it names none. Ingest takes the row only where the push's signer reads and writes the repo at the push's pin, as a device that could write `m/` and `i/` itself: the message then keeps the row's `id`, its `time`'s month and every label, `tls_label`, `tls_basis` and `auth_results` among them, the row written with `merged` set and `m/` as carried. From any other signer the row is dropped, with the merged alarm, and the deposit ingested as any other, under its own id. Evs holds no merge-only ref kind, so the merging device's own deposit ref carries these (question storage-mail-merge-grace-merge-ref).

## `i/`: the message list

A `MailIndexSegment` is one `entries` record per message and nothing else, so an empty segment is no bytes and a new one is its first record. Encoded, it is the bytes it held before and then one record, so a writer appends: it adds the tag, length and encoded `IndexEntry` to the bytes it read and writes those. It never re-encodes what it read, so a newer writer's fields stay, and §11.7's git delta against the previous version is a copy and that record.

A writer takes the month's highest `<n>`. It starts `<n>` + 1 when the record would take the segment past 1,048,576 B or past 4,096 entries. A racing write gets evs's path 409, re-reads and starts again. A re-checkpoint (15.7) rewrites a segment without its erased entries and keeps its `<n>`, and a full segment stays under the 1,088 KiB §15.7 lets it re-key.

Readers read a segment only up to 1,048,576 B, the writers' bound (owner decision 815). A writer takes a newest segment already past it as closed and starts `<n>` + 1; the index build and group-ref sync skip such a segment; an erasure refuses it. So no oversized segment blocks a month's mail.

A segment is in append order, which is not time order. A list runs by `time`, newest first, then by `id` as bytes, highest first. An `id` has one entry, and a reader that meets another keeps the first.

| `IndexEntry` field | Cap | Past it |
|---|---|---|
| `address` | 318 B | never: it is a repo's own recipient |
| `from`, `subject` | 512 B | cut on a UTF-8 boundary |
| `snippet` | 200 B (15.7) | cut on a UTF-8 boundary |
| `message_id` | 256 B | left empty, since a cut id matches nothing |
| `one_time_code` | 32 B | left empty |
| `attachments` | 32 | the rest left out |
| `MailAttachment.name` | 256 B | cut on a UTF-8 boundary |
| `MailAttachment.type` | 128 B | cut on a UTF-8 boundary |
| `MailTlsBasis.operator_id` | 64 B | never: the list is ours |
| `file_names` | 16, and 1,024 B in all | the rest left out |
| `file_names`, one name | 512 B | left out, since a cut name names nothing |
| `sent_to` | 32 | the rest left out |

An entry at these caps takes under 16 KiB, so a segment holds at least 64.

- **`address`** is the first of the deposit's recipients in this repo.
- **`thread_key`** is the first 16 B of SHA-256 over a message id without its brackets: the first of `References`, else the first of `In-Reply-To`, else the message's own `Message-ID`. A message with none of these takes its `id`. So two devices ingesting one thread agree.
- **`auth_results`** summarizes the evidence for a list. `dkim` is pass if any selected signature passed, else the first selected one's verdict, else 0. `checks_incomplete` says `limits` was set. `evidence_unavailable` says a receiver sealed none. The `Authentication-Results` header in `m/` has the rest. `spf` and `dkim` speak for whatever domain the sender chose, so only `dmarc` says anything about From, and a list never shows either as the sender's.
- **`tls_label`** is 0 on a sent copy, which no reception labeled: a sent message's level is `MailOutcome.tls_level`. A reader shows 0 as no label, never as validated. `MAIL_TLS_MEMBER_SIGNED` is same-network mail, whose sender's signature replaces the label (D-MAIL-8), under the deposit rule above.
- **`tls_basis`** has `rule` 0 on opportunistic mail and `list_version` on every label decided against the list, so a recheck knows which list it read.
- **`spam_score`** is parts per thousand, 0 to 1,000, and a reader takes more as 1,000.
- **`file_names`** holds each file that the subject and the text name, once, in their order and as written: a whole `ur://` link, or a word that ends as a file's name does. An address on the web or of a mail is none. A name opens nothing: a search resolves it against the files its reader may read then, so it finds a file by an email about it without opening one (DESIGN-COMPUTE.md 39.11). An entry written before the field has none, and its attachments still name files.
- **`sent_to`** is set on a sent copy alone, by the sending device: the first 8 B of SHA-256 of each address its To, Cc and Bcc name, in lower case, read as a big-endian number. It says only whether the person has written to an address, which ranks what a stranger sends under the rest. A reader ignores it on any other entry.
- **`merged`** marks a row a merge carried from another store (§11.12), whose labels are the source's reception's: a list may say so beside the label. Only ingest of a merge's deposit sets it.

## `f/`: flags and the clock

A `MailFlagSegment` is one `ops` record per op and nothing else, and grows and closes as `i/` does, at 4,096 ops. An op at its caps takes under 128 B, so the count binds before any byte bound.

An op changes one key, (`message_id`, `op`, `label`), and `set` says which way. A member's flags on a group message sit in that member's own mailbox, under the group message's month and id, and the group repo's `f/` holds what its admins set, its trash among them (15.7). `label` is empty unless `op` is label, and at most 64 B. These labels have a meaning of their own, and any other name is the person's own:

| Label | Meaning |
|---|---|
| `sent` | A sent copy (15.10), an ordinary entry the sending device writes. |
| `spam` | A person's verdict that the message is spam, which `s/model` trains on and which outranks `spam_score`. |
| `not-spam` | A person's verdict that it is not, as `spam` is. |
| `archive` | A person's archive (QD-1477): the message leaves the Inbox folder for the Archive folder and is kept. Trash and then spam keep their precedence over it, so an archived message in trash is in Trash and not Archive, and one that is spam in Spam and not Archive. |
| `rule:unopened_lists` | The message whose unsubscribe link the person's rule "Unsubscribe from lists I never open" used (15.9.2), set once the list took the request and cleared if a reply to it bounced. It moves the message to no folder, and no agent sets it. |
| `reported` | The message's headers were reported to URnetwork's spam controls (§15.9's Mail tools item 3), so no device reports it again. It moves the message to no folder. |
| `reported-provider` | A report carrying the message was sent to its sender's provider, as `reported` is. |

A reader's folders follow from these, a message's trash op and its `spam_score`: Trash holds what is in trash, and every other folder leaves it out; Spam holds a person's `spam` verdict, else with no verdict a `spam_score` at or past the mailbox's threshold; Sent holds `sent`; Inbox leaves out spam, `sent` and `archive`; Archive holds `archive` that is not spam; a label's folder holds that label. The label is sealed in `f/` like every op, so `archive` adds no field and no value any server sees.

The clock is one number, `hlc`, holding what plan-MAIL-format-bytes#5 wrote as `hlc_ms` and `hlc_count`, so it compares as one and cannot wrap. `hlc_count`'s number, 6, stays reserved.

```text
hlc      wall << 16 | counter: wall the ms since the epoch in 48 bits, counter 16 bits
tick     hlc = max(now << 16, last + 1), last + 1 stopping at 2^64 - 1; then last = hlc
read     last = max(last, each op's hlc), for every f/ file the device reads
order    of two ops on one key, the higher (hlc, sidecar_id, set) wins: hlc as a number, sidecar_id as
         bytes, then true over false
```

`last` is per mailbox and needs no storage: a restart rebuilds it from `f/`, and an op that never reached `f/` has nothing to order against. A counter past 65,535 carries into `wall`. Since `order` is total over what an op says, devices that hold the same ops agree in any order of arrival. The sidecar id breaks equal clocks, and `set` two ops from one device whose clock stepped back.

The winning op's `wall` dates a trash for the 30-day shred. An op naming an erased message is ignored.

## The other mailbox files

- **`r/`.** A `MailGroupRef`, whose `<yyyymm>` and `<id>` are the group message's, and whose `message_id` equals `<id>`.
- **`o/`.** The file is u32be(length) ‖ `Signed` ‖ the message's RFC 5322 bytes (plan-SMTP-wire-gaps#4): the length counts the `Signed`'s encoding, and the message runs to the file's end. The `Signed` (`bridge/signed.proto`) has type `SIGNED_SMTP_OUTBOX` (0x1601) and purpose `smtp-outbox`, and its `body` is an encoded `SmtpOutboxEntry`, signed by the composing device's identity key (D-SMTP-18). SMTP-M9-09 registers that type and purpose. A sending host verifies `body` as stored, parses it only after that (§6.9), refuses an entry whose `effect_key` is not the path's, and refuses a message whose SHA-256 is not `message_sha256`. `sender` is the envelope's address at `b.<net>.<root>`. `flags` are `SmtpPreamble.flags`. `tl4_domains` carries the composing device's TL4 approvals to the prover host. `approval_not_after` is the approval's `not_after`, 0 with no approval, and §16's expiry row puts the retry window's end 10 min past it. A forward's `effect_key` is SHA-256("urnetwork-sidecar-v1/mail-forward" || its message id), so racing readers queue one.
- **`or/`.** A `MailOutcomeRecord` holds one `MailOutcome` per recipient domain, rewritten by the sending device as each finishes, and kept 30 days. `mode` 0 is §14.5's `unknown`. `byte_count` and `cap_byte_count` are set only on `too_large`, `retry_after_ms` on `deferred`, and `reply_code` on `refused`. `update_time_ms` is the sending device's last write of that domain's result. `tls_level` is the send's I-11 label, 1 to 4 for TL1 to TL4, or 0 if none was reached. `send_id` (QD-1122) is the send's 16-byte id, the left side of the `o/` entry's Message-ID in `MailOutboxMessageId`'s form (the lowercase base32 of those bytes): the writer that creates the record reads it from the entry standing under the same `effect_key`, and every later write keeps it, so `GetSendResult` and `mail_send` find a send's record by it on every device of the member once its `o/` entry is gone. A record created with no entry, or whose message names no id of that form, as a mail client's submission may, has none, and a reader takes a record with none, or one written before the field, as before: its outcomes, naming no send. It is sealed with the rest of the file, so it needs no §2.8 row.
- While a domain has recipients left to try, `recipient_progress` can hold its confirmed deliveries and permanent RCPT refusals as zero-based ordinals in that domain’s deduplicated envelope order. Each entry names its domain. Its SHA-256 covers the hash of the deterministic `SmtpOutboxEntry`, the domain, and every canonical recipient at that domain, each prefixed by its 8-byte big-endian length. Writers merge completed ordinals on a conflicting update. A record with this field absent uses its ordinary domain outcomes. Public send results expose the domain outcomes alone.
- **`p/`.** `MailProverRecord` is rewritten at each measurement, and `measure_time_ms` says when.
- **`forward`.** `burners` lists the opted-in `<blabel>`s, and `verified_time_ms` is when the address confirmed its 6-digit code (15.10). `addresses` lists the member's own addresses whose mail is forwarded whole, lowercase, each as its record spells it. `day` is the UTC day the counts are of, in days since 1970-01-01: `day_count` the messages forwarded on it and `day_left_count` those that stayed in the mailbox alone past the day's limit. `recent` holds the effect keys of the newest counted forwards, newest last, so a retry counts once and a run of refusals is found by them. `pause` says why nothing is forwarded (`MailForwardPause`), and `pause_time_ms` since when: only a new code ends it. A writer replaces the entry at the version it read. The evs push signs it, as every mailbox file.
- **`ra/`.** `<token>` is the lowercase base32 of the first 16 bytes of HMAC-SHA-256 over the original sender's lowercase address under the mailbox's reverse-alias key, and the record holds what it stands for. A relay's `effect_key` is SHA-256("urnetwork-sidecar-v1/mail-relay" || its message id).
- **`vault/<h>/reverse-alias-key`.** `MailReverseAliasKey.key` is that MAC's 32-byte key, created only if absent by the first forwarding device and read only by the owner's consented devices, as vault entries are (QD-1095). No entry id spells its name, so a vault listing passes it over.
- **`rcpt/`.** A `MailRecipientApproval` approves (`alias`, `recipient`): `decision` is the stored `Signed` of one `ApprovalDecision` on channel device or presence, and `action` the stored `CanonicalAction` of kind mail_send it approved, which lists the recipient (owner decision 280, QD-1094). Created only if absent after the use is done, kept until a person removes it, and re-verified at each use under the reader's current pin; a harness decision makes none.

## `s/model`: the spam filter

A `MailSpamModel` is one mailbox's naive Bayes filter (§15.9), which its people's `spam` and `not-spam` verdicts train and which readers score each message by at ingest, writing `IndexEntry.spam_score`. `version` is 1, and a reader refuses another, 0 included. `counts` holds 8,194 values: the spam messages trained, the not-spam messages trained, then the spam count of each of 4,096 feature buckets, then each bucket's not-spam count. A bucket counts the trained messages of its class that held a feature in it, each feature once a message, so no bucket counts more messages than its class, and a reader refuses a model where one does.

- **Features.** The From domain as `f:<domain>`, each attachment's media type as `a:<type>`, then the words of the subject as `s:<word>` and of the first text part's first 16 KiB as `t:<word>`: runs of letters and digits, lowercased, of 2 to 32 bytes and not of digits alone. At most 512 distinct features a message, the first met kept.
- **Buckets.** A feature's bucket is FNV-1a (32-bit) over its text, modulo 4,096, so every leg puts it in the same one.
- **Counts.** Each is held below 2^20, three varint bytes, so a model takes at most about 24 KiB, under the 64 KiB a reader reads. Once more messages than the settings keep are trained, every count is halved, so old verdicts weigh less.
- **Writes.** A device teaches the model a verdict it wrote, once, by a path CAS on `s/model`, reading again on another device's write. Changing a verdict unlearns the old one and learns the new one in one write.

How a score follows from the model, the rules over the sealed results and the person's own verdict is MAIL-M7-12's (`mail_spam.go`), and none of it is format.

## `s/inboxes`: personal inbox preferences

QD-1727 keeps the member's preferences in their own sealed mailbox, including preferences for a group inbox. Entries are ordered by the lowercase canonical address from mailcfg. An absent entry uses the address as its name, includes the inbox in All inboxes and enables notifications. Categories always stay outside All inboxes (Q-UI-7). The format bounds come from the mail component's inbox settings.

The owner's consented devices read the current head before applying a change with a path CAS. After a conflict they read the head again and apply only the requested field changes. The application control path requires confirmation and the MCP and Harness EVS paths refuse the file. Mailbox sharing and audit-reader keys retain their existing EVS scope.

`reports` holds where the member's spam reports go (§15.9's Mail tools item 3, QD-1768): `network_off` turns off those to URnetwork's spam controls, on at first; `provider_on` turns on those to the sender's provider, off at first; and `notice_time_ms` is when the member read what a report sends, 0 for never, before which no device sends one. Absent, it reads as all three zero. It changes as an entry does, only the fields asked for, and a writer keeps it when it changes an entry.

## `mailcfg`

A record's authority is its evs push, whose signer readers check per version (§11.7). `MailAddress.creator` is that signer on the creating push (plan-MAIL-small-readings' reading 15), and a record whose field differs is ignored. A burn or pause is a later version of the same `burner/` path. `effect_key` is empty when no decision made the record.

A category is a chain of `burner/` records (§15.9's Rotation, owner decisions 911 and 912; AN-10). `name` is the local part the category's address keeps, a valid local part or empty: a rotation sets it on both labels, a plain creation leaves it empty, and a later version may only set it where it was empty. Rotating writes two paths in one push, all or none: the new label's record, created only if the path never stood, with `predecessor` naming the old label, `name` the kept local part and the rotation's `effect_key`, whose DRBG drew the label as a new burner's; and the old label's next version, with `successor`, `rotated` and `ends`, which no later version changes or clears. `ends` is `rotated` plus the keep (30 days by default, a setting) or `rotated` itself when the person stops it now, in which case that version is also burned. A label that has a successor receives until `ends` and from then on answers as a burned one, whether or not a device has burned it yet; the owner's first device past `ends` writes the burn, once, as a later version on the version it read. The burn of a rotated label leaves the category's vault entries and its mail as they are. `predecessor` and `successor` are word-number labels other than the record's own, and a record has `successor`, `rotated` and `ends` all set or none, with `ends` no earlier than `rotated`.

A label can be made ahead of its site, for Apple's AutoFill extension, which runs in a process where no Sidecar can (§15.9; `mail_burner_spare.go`). Its record's `spare` is the 16-byte sidecar_id of the one device that may give it out, and it receives mail like any burner. A later version of the record may clear `spare`, once a site has the label, and none may set or change it.

## Vault entries

`entry_id` is 16 random bytes. `password_history` runs oldest first. `totp` follows RFC 6238, and a writer sets all four fields, so a reader never guesses a default. `state` is live, or burned once its burner burns: pausing a burner leaves it live.

`passkey` is the site's one passkey (§15.8; AN-8), a WebAuthn credential of the ES256 algorithm (COSE -7, P-256). Only a person's passkey creation writes it, through the vault's compare-and-swap: a Put of the entry keeps the passkey the newest version holds, whatever the caller sent, and a second creation for the entry replaces the standing passkey only when the person says so. `credential_id` is 16 random bytes. `rp_id` is the relying party's id, a host name whose registrable domain (the public suffix list's eTLD+1) is one the entry's `urls` name. `user_handle` is the relying party's `user.id`, 1 to 64 bytes, and `user_name` its `user.name`. `private_key` is the P-256 scalar, 32 bytes big-endian. It leaves the core in no answer: the registration carries the public key, and an assertion a signature. `created` is milliseconds since the epoch. The entry is sealed as a whole, so the private key shares its slot, and deleting the entry shreds it with every version. The authenticator data the vault writes for this credential has an all-zero AAGUID, a signature counter of 0 (WebAuthn's no-counter value, since every consented device signs with one key), and the backup-eligible and backup-state flags set. The user-verified flag is set only where the app verified the person.

## Hints

`MailHint` rides `PushHint.hint`, at most 256 B, with `PushHint.kind` `MAIL_HINT` (0x1702) on topic `mail`. It says a kind and a host, `mx` or `mx.<scope>`, as `mail_host_key` names it (§2.8's mx-3), so it carries nothing a server does not hold. The router raises `MAIL_HINT_RECEIVER_NEEDED` when it meets a host with no receiver, to that host's published receivers (plan-MAIL-hints#2). `MAIL_HINT_DEPOSIT` is reserved and never sent: a deposit reaches its readers by evs's `evs:<repo_id>` hint (plan-MAIL-hints#1). A kind of 0 is a protocol error (§6.11).

## Not fixed here

- How evs seals and slots a deposit's body (§11, plan-EVS1-format-bytes).
- `SIGNED_SMTP_OUTBOX` and `smtp-outbox`, which SMTP-M9-09 registers.
