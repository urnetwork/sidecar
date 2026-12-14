# Refusing mail from blocked senders: research notes

Date: 2026-12-10.

Question: how should a mail server refuse mail from senders a user has blocked, so that the mail is never received and the sender gets a bounce? The product is an end-to-end encrypted mail service whose server sees only ciphertext and a few headers. The owner's words: "bounce (never receive) any sender that is on the block list. we will treat blocked email as undelivered and bounced."

Standards in force on 2026-12-10:
- SMTP is still RFC 5321 (October 2008) [S1].
  - Its successor, draft-ietf-emailcore-rfc5321bis-45 (2 December 2026), is IESG-approved and in the RFC Editor queue, but it is not yet an RFC [S2].
  - The passages quoted below are unchanged in -45 except where noted.
- DMARC is now RFC 9989 (May 2026), which obsoletes RFC 7489 and RFC 9091 [S16].
- ARC is RFC 8617 (July 2019) and is still Experimental [S18].
- The IANA enhanced status code registry (last updated 2024-12-06) has no code for "sender blocked by this recipient". X.7.1 is still the closest fit [S6].

Local copies of every RFC, draft and PDF quoted here, and of the provider pages, were kept with the research, outside the repository. The quotes were checked against those copies.

**Checked again for entry 19 (2026-12-10).** Every RFC number and section cited here was checked against the RFC's text, and every quote from an RFC, a draft, M3AAWG's PDFs and the provider pages that entry 19 uses was found in the local copies. RFC 9989 is DMARC (May 2026, obsoleting RFC 7489 and RFC 9091); its §7.4 holds the warning that refusing a list's posts can get the address unsubscribed. Some quotes come from pages with no usable local copy: Microsoft Learn's two pages [S34, S35], Proton's blog [S45, S46] and the FTC's post [S49]. They were not checked again, and entry 19 rests on none of them.

---

## 0. Recommendation in brief

1. **Refuse inside the SMTP session. Never accept and then bounce.**
   - **At RCPT TO:** match the envelope sender (MAIL FROM) against that recipient's block list. Refuse only that recipient.
   - **At the end of DATA**, before replying to the final ".": match the header From (and List-Id). Refuse the transaction.
   - In both cases the sending MTA writes the bounce (DSN) to its own sender. We never originate a bounce.
2. **Use reply `550` with enhanced code `5.7.1`** and neutral text, the same text used for every other policy refusal, for example `550 5.7.1 Delivery not authorized, message refused`.
   - Don't name the user or say "blocked".
   - Don't use 4xx (the sender retries for days), 5.1.1 (a false "no such user") or the RFC 7372 authentication codes.
3. **Match keys come from what the user chose.** That is the header From address, or its domain, of the message the user blocked from.
   - Apply them to the envelope sender at RCPT and to the header From at DATA.
   - A domain block covers its subdomains.
   - Never match on display names, on an unaligned DKIM d=, or on a Return-Path domain alone.
4. **Multi-recipient transactions: one account per transaction.**
   - Defer the recipients of other accounts with `452 4.5.3`, so that a refusal after DATA still affects only one account.
   - Fallback if that delay is unacceptable: accept the message. Then send our own DSN only when SPF passes for the MAIL FROM domain, and otherwise drop the message.
5. **Storage: per-user HMAC tags under a key held outside the database.**
   - The readable list lives only on the user's devices, end-to-end encrypted.
   - The server still sees every delivery attempt and can test any (user, sender) pair. That cannot be avoided while it decides alone at SMTP time.

---

## 1. SMTP refusal

### 1.1 When to reject

| Stage | What the server knows | Refuse per recipient? | Notes |
|---|---|---|---|
| MAIL FROM | Client IP, HELO, envelope sender | No recipient is known yet | The block list is per recipient, so the decision can't be made here. Wait for RCPT [S1 §3.3, S13]. |
| RCPT TO | The above, plus each recipient | **Yes**: each RCPT gets its own reply | Best stage. No message data is transferred and other recipients are unaffected. |
| After DATA (end of data) | Full headers and body | **No**: one reply for the whole transaction | Still in-session, so the client writes the DSN. The only stage where the header From is known. |
| After acceptance (250 sent) | Everything | n/a | We would have to write the bounce ourselves. That is backscatter when the sender is forged (section 2). Avoid. |

Key requirements:

- **Wait for RCPT.** RFC 5321 §3.3 [S1]: "there are circumstances in which the acceptability of the reverse-path may not be determined until one or more forward-paths (in RCPT commands) can be examined. In those cases, the server MAY reasonably accept the reverse-path (with a 250 reply) and then report problems after the forward-paths are received and examined. Normally, failures produce 550 or 553 replies."
- **Postfix waits for RCPT by default** (postconf(5) `smtpd_delay_reject = yes`) [S13]: "This feature is turned on by default because some clients apparently mis-behave when the Postfix SMTP server rejects commands before RCPT TO." It adds: "it allows Postfix to log recipient address information when rejecting a client name/address or sender address, so that it is possible to find out whose mail is being rejected."
- **Refusal after DATA is allowed for policy.** RFC 5321 §3.3: "If the verb is initially accepted and the 354 reply issued, the DATA command should fail only if the mail transaction was incomplete (for example, no recipients), if resources were unavailable (including, of course, the server unexpectedly becoming unavailable), or if the server determines that the message should be rejected for policy or other reasons."
- **If every RCPT was refused**, RFC 5321 §3.3 says the server "MAY return a "command out of sequence" (503) or "no valid recipients" (554) reply in response to the DATA command."
- **A site may refuse for its own reasons.** RFC 5321 §7.9: "It is a well-established principle that an SMTP server may refuse to accept mail for any operational or technical reason that makes sense to the site providing the server." The same section: "When mail is rejected for these or other policy reasons, a 550 code SHOULD be used in response to EHLO (or HELO), MAIL, or RCPT as appropriate."
- **The server must answer the final "." quickly.** RFC 5321 §6.1: "a receiver-SMTP MUST seek to minimize the time required to respond to the final <CRLF>.<CRLF> end of data indicator." A lookup of a few tags is fast enough.
- **E2EE note:** refusal after DATA means the server must read the header section in plaintext at arrival. It already does this for any unencrypted inbound mail. Parse only the header block, keep nothing, and discard the body on refusal.

### 1.2 Which codes

- **Basic code 550.** RFC 5321 §4.2.2 [S1]: "550 Requested action not taken: mailbox unavailable (e.g., mailbox not found, no access, or command rejected for policy reasons)". Section 7.9 says 550 SHOULD be used for policy refusals (quoted above).
- **Enhanced code 5.7.1.** RFC 3463 X.7.1 "Delivery not authorized, message refused" [S3]: "The sender is not authorized to send to the destination. This can be the result of per-host or per-recipient filtering. This memo does not discuss the merits of any such filtering, but provides a mechanism to report such. This is useful only as a permanent error." The IANA registry lists 550 among its associated basic codes [S6].
- **Sieve refusals use the same codes.** RFC 5429 §2.5 is the IETF standard for a user's own filter refusing mail [S9]: "If the SMTP/LMTP server supports RFC 2034 [ENHANCED-CODES], it MUST prepend an appropriate Enhanced Error Code to the "reason" text. Enhanced Error code 5.7.1 or a more generic 5.7.0 are RECOMMENDED." Section 2.1.1: "Sieve implementations that are able to reject messages at the SMTP/LMTP level MUST do so and SHOULD use the 550 response code."
- **Other policy refusals use 550 5.7.1 too.** RFC 7208 §8.4 for SPF fail [S15]: "it SHOULD use an SMTP reply code of 550 (see [RFC5321]) and, if supported, the 5.7.1 enhanced status code". RFC 7372 later gave SPF fail its own code, X.7.23. RFC 9989 §7.2's example is `550 5.7.1 Email rejected per DMARC policy for example.com` [S16].
- **How enhanced codes appear (RFC 2034 §4)** [S5]:
  - A server that advertises ENHANCEDSTATUSCODES "must preface the text part of almost all response lines with a status code".
  - "a 5xx response must incorporate a 5.X.X code".
- **Why not the RFC 7372 codes:** X.7.20 to X.7.26 report authentication failures. A user block is not one. RFC 7372 §5 [S4]: "Use of these codes reveals local policy with respect to email authentication, which can be useful information to actors attempting to deliver undesired mail. ... if an operator wishes not to reveal this aspect of local policy, it can continue using a generic result code such as 5.7.7, 5.7.1, or even 5.7.0."
- **Why not 4xx:**
  - X.7.1 is "useful only as a permanent error".
  - A 4xx makes the client retry. RFC 5321 §4.5.4.1 [S1]: "the retry interval SHOULD be at least 30 minutes"; "the give-up time generally needs to be at least 4-5 days". The bounce would come days late.
  - RFC 5429 §2.5 does allow a 4XX on the first attempt to avoid "immediately" disclosing the reason. That delays the bounce, so it is not recommended here.
- **Why not 5.1.1 (no such user) or 5.2.1 (mailbox disabled):** both are untrue for a live account. 5.2.1 means "The mailbox exists, but is not accepting messages", which is not the case here because the mailbox accepts everyone else. RFC 3463 §2: "Mail system specific status codes should be mapped as close as possible to the standard status codes. Servers should send only defined, registered status codes." A false 5.1.1 would also make list senders suppress the address permanently, which breaks a later unblock.
- **Reply text: neutral, with no user identifiers.**
  - RFC 9989 §7.2 [S16]: "revealing the reason for the rejection might give an attacker enough information to bypass those efforts on a later attempt, though it might also assist a legitimate client to determine the source of some local issue that caused the rejection."
  - RFC 2034 §7: "Additional detail in server responses axiomatically provides additional information about the server."
  - Recommended: `550 5.7.1 Delivery not authorized, message refused`, the RFC 3463 title. Use the same text for every policy refusal the service issues.

### 1.3 What the sender sees

- **The client MTA keeps the message and writes the DSN.**
  - RFC 5321 §4.2.5 [S1]: "When an SMTP server returns a permanent error status (5yz) code after the DATA command is completed with <CRLF>.<CRLF>, it MUST NOT make any subsequent attempt to deliver the message. As with temporary error status codes, the SMTP client retains responsibility for the message".
  - RFC 9989 §7.2 [S16] describes a "full rejection": "the SMTP server issues a 5xy reply code to the DATA command as an indication to the SMTP client that the transaction failed; the SMTP client is then responsible for generating a notification that delivery failed (see Section 4.2.5 of [RFC5321])."
- **A refused RCPT gives a "failed" DSN.**
  - RFC 3461 §5.2.2(f) [S7]: "If a NOTIFY parameter was not supplied for a recipient, and the SMTP server returns a permanent failure (5xx) reply-code in response to a RCPT command, the client MUST issue a "failed" DSN for that recipient."
  - §5.2.6(c), for a conforming MTA that can't deliver: "If no NOTIFY parameter was supplied for the recipient, a "failed" DSN MUST be issued."
- **The DSN carries our reply text.** RFC 3464 §2.3.6 [S8]: "For a "failed" or "delayed" recipient, the Diagnostic-Code DSN field contains the actual diagnostic code issued by the mail transport." And: "the presence of a Remote-MTA field indicates that the Diagnostic Code was issued by the Remote MTA." Whatever text we put after `550 5.7.1` reaches the sender.
- **What it looks like:**
  - At Gmail the bounce comes from "Mail Delivery Subsystem ([Gmail's bounce address])." with a subject that "is often "Delivery Status Notification (Failure).""; the sender reads "the error message that explains why Gmail can't deliver your email" [S30].
  - For bulk mail the DSN goes to the sender's bounce processor, not to a person. Each message has its own return path (VERP: "each recipient of the message sees a different envelope sender address" [S24]).
  - M3AAWG Sender BCP v4.0 (updated 2026-11-20) [S25]: "When a receiver returns an email to the sender, it is usually returned synchronously, or "rejected" in the SMTP conversation initiated by the sender." And: "Senders who receive these bounces must look at the descriptive text to determine how to handle the specific address on their list."
- **Cases where no bounce is sent:**
  - The sender asked for none. RFC 3461 §4.1: "A NOTIFY parameter value of "NEVER" requests that a DSN not be returned to the sender under any conditions."
  - The reverse-path is null (`MAIL FROM:<>`, such as auto-replies and DSNs). RFC 3461 §5.2: "A DSN MUST NOT be returned to the sender for any message for which the return address from the SMTP MAIL command was NULL ("<>")". RFC 5321 §6.1 says the same.
  - Mailing lists: the bounce goes to the list, not the author. RFC 5321 §3.9.2: "The return (backward-pointing) address in the envelope is changed so that all error messages generated by the final deliveries will be returned to a list administrator, not to the message originator". RFC 3461 §5.2.7 says the same.
  - Forwarders that rewrite MAIL FROM pass the rejection back themselves. RFC 7208 App. D.2 [S15]: "This means mail rejected from the external mailbox will have to be forwarded back to the original sender by the forwarding service."

So "the sender gets a bounce" holds for person-to-person mail from mailbox providers, which is the common case. It is not guaranteed for lists, forwarders, NOTIFY=NEVER or null senders.

### 1.4 Per-recipient refusal in a multi-recipient transaction

- **At RCPT, refusal is per recipient.** Reply 550 5.7.1 to the blocking recipient's RCPT and 250 to the others. The client delivers to the accepted recipients and writes a DSN for the refused one (§1.3).
- **After DATA, plain SMTP has one reply for all recipients.**
  - RFC 2033 §3 (LMTP) [S10]: "a single mail transaction may specify multiple recipients and the final "." of the DATA command may return only one reply code, to indicate the status of the entire transaction."
  - LMTP fixes this with "one reply for each previously successful RCPT command" (§4.2). But "it MUST NOT be used on the TCP service port 25" and "SHOULD NOT be used over wide area networks", so LMTP only helps inside our own system.
- **The standards' answer is to accept and send DSNs.** RFC 5429 §2.1.2 [S9]: "An implementation may receive a message via SMTP that has more than one RCPT TO that has been accepted by the server, and at least one but not all of them are refusing delivery ... In this case, the server MUST accept the message and generate DSNs for all recipients that are refusing it. Note that this exception does not apply to LMTP, as LMTP is able to reject messages on a per-recipient basis."
- **Refusing late and partially is discouraged.** RFC 5321 §3.3: "Using a "550 mailbox not found" (or equivalent) reply code after the data are accepted makes it difficult or impossible for the client to determine which recipients failed."
- **Options:**
  1. **One account per transaction (recommended).** When a second RCPT names a different account, reply `452 4.5.3`. The client retries those recipients in a later transaction, so every refusal stays in-session.
     - Exim documents this approach [S12]: "PRDR may be used to support per-user content filtering. Without it one must defer any recipient after the first that has a different content-filter configuration."
     - RFC 3463 X.5.3 "Too many recipients": "This error should normally result in the segmentation of the message into two, the remainder of the recipients to be delivered on a subsequent delivery attempt."
     - RFC 5321 §4.5.3.1.10 [S1]: "If an SMTP server has an implementation limit on the number of RCPT commands and this limit is exhausted, it MUST use a response code of 452".
     - Costs:
       - It strains RFC 5321 §4.5.3.1.8: "The minimum total number of recipients that MUST be buffered is 100 recipients. Rejection of messages (for excessive recipients) with fewer than 100 RCPT commands is a violation of this specification." A 452 defers recipients rather than rejecting the message, but this is not what the rule intends.
       - It delays the other accounts' copy by one retry interval.
       - For a burner product, transactions to several accounts are rare. RCPTs to several addresses of the same account share one block list and need no split.
  2. **PRDR, where the client offers it.** PRDR (draft-hall-prdr-00, April 2007, expired, never standardized [S11]) lets the server reply per recipient after DATA. Exim's ACL for it "may accept, defer or deny for individual recipients" [S12]. Few clients use it, so it can't be relied on.
  3. **Fallback: accept, then send our own DSN only to an authenticated return path.**
     - If SPF passes for the MAIL FROM domain, the return path is authorized, so the DSN is not backscatter (section 2).
     - If SPF does not pass, drop the message. RFC 5321 §6.2 permits silent dropping only with "very high confidence that the messages are seriously fraudulent or otherwise inappropriate". Unauthenticated mail claiming a blocked sender's identity is a weak fit for that test.
- **Before DATA, block on the envelope only.** If the envelope already matches, refuse that RCPT. No splitting is needed.

---

## 2. Backscatter: why never accept and then bounce

- **Definition.** Postfix BACKSCATTER_README [S14]: "When a spammer or worm sends mail with forged sender addresses, innocent sites are flooded with undeliverable mail notifications. This is called backscatter mail."
- **What an accepting server owes.** Once a server sends 250 it owns the message. RFC 5321 §6.1 [S1]: "If there is a delivery failure after acceptance of a message, the receiver-SMTP MUST formulate and mail a notification message. ... The recipient of this notification MUST be the address from the envelope return path". If that path is forged, the notice goes to an innocent third party.
- **SPF guidance.** RFC 7208 §2.5 [S15]: "Generating non-delivery notifications to forged identities that have failed the authorization check often constitutes backscatter, i.e., nuisance rejection notices that are not actionable. Operators are strongly advised to avoid such practices." Section 11.5.2: "In practice, such non-delivery notifications can be misdirected, such as when an MTA accepts an email and only later generates the notification to a forged address, or when an email forwarder does not direct the bounce back to the original sender."
- **DMARC guidance.** RFC 9989 §7.2 [S16]: "The DMARC mechanism calls for rejection of a message during the SMTP session under certain circumstances. This is preferable to generation of a Delivery Status Notification [RFC3464], since fraudulent messages caught and rejected using the DMARC mechanism would then result in the annoying generation of such failure reports that go back to the RFC5321.MailFrom address."
- **Sieve guidance.** RFC 5429 [S9] changed Sieve "reject" because the old version sent mail after acceptance: "By rejecting the message at the protocol level, it is less likely that an MDN will be needed, and thus less likely that an MDN will be misdirected at an innocent third-party." Section 4: "rejecting messages before delivery is better than accepting and bouncing them." Section 2.1.1: "The risk that these actions will generate blowback spam are minimized but cannot be eliminated completely even in the case of "ereject"".
  - The leftover risk is an innocent relay or forwarder that accepted forged mail and then bounces our refusal to the forged address.
- **Auto-responses (RFC 3834 §2) [S21].** Responders must not reply blindly. One reason given is "to avoid inappropriately revealing personal information about the recipient".
- **Fastmail's history.** Fastmail removed its user "bounce" feature on 2009-04-15 [S39]: "These days the "From" address on most unwanted emails are forged and random, so bouncing an email really just generates backscatter emails, which themselves are considered spam." On 2012-04-24 it turned all user "reject" rules into silent discards [S40]: "This will completely eliminate bounces generated by user filtering rules." Its reason was that bounces could hit "a spamtrap address that can affect the reputation of our sending IP addresses."
  - Both of these were bounces sent *after acceptance*. Refusing during the SMTP session is a different mechanism. It hands the bounce to the client that offered the message, which for person-to-person mail is the sender's own provider.

Rule: decide before the reply that ends the transaction (the RCPT reply, or the reply to the final "."). The only exception is the multi-recipient fallback in §1.4 option 3, and there the DSN goes only to an SPF-authenticated return path.

---

## 3. What to match on

### 3.1 The identities and what authenticates them

| Identity | Available at | Authenticated by | Notes |
|---|---|---|---|
| Envelope sender (RFC5321.MailFrom) | MAIL FROM (match at RCPT) | SPF, domain only | The address for bounces. RFC 5321 §3.3: the reverse-path "can be used to report errors". Bulk mail uses VERP addresses unique to each message [S24], often on the ESP's own domain [S15 App. E] or a brand bounce subdomain such as `bounce@bounce.mybrand.com` [S25]. Forwarders and lists replace it [S15 App. D.2, S1 §3.9.2]. RFC 7208 §11.5: these values "are not validated in the SMTP process." |
| Header From (RFC5322.From) | After DATA | DMARC, through an aligned SPF or DKIM pass | What the user sees and what they block. RFC 5322 §3.6.2 [S19]: "The "From:" field specifies the author(s) of the message". RFC 9989 §3.2.2: "The Author Domain is the domain name of the apparent author as extracted from the RFC5322.From header field." DKIM must sign it: RFC 6376 §5.4 [S17]: "The From header field MUST be signed". |
| DKIM d= | After DATA | DKIM | RFC 6376: "The SDID claiming responsibility for an introduction of a message into the mail stream". Only an aligned d= says anything about the author. RFC 9989 §4.4.1: "a message can bear a valid signature from any domain, even one used by a bad actor. Only a DKIM-Authenticated Identifier that has Identifier Alignment with the Author Domain is enough to validate the authorized use of the Author Domain." |
| DMARC-aligned domain | After DATA | DMARC pass | RFC 9989 §3.2.10.1: relaxed alignment means the Author Domain "has the same Organizational Domain" as an authenticated identifier. §3.2.14: "A domain's Organizational Domain is the domain at the top of the namespace hierarchy for that domain while having the same administrative authority as the domain." |
| Display name | After DATA | Nothing | RFC 5322 §3.4: the display name is what "could be displayed to the user of a mail application". RFC 9989 §11.4: the address can be "an arbitrary address or domain name while containing a well-known name (a person, brand, role, etc.) in the display name". "Such attacks, known as display name attacks, are out of scope for DMARC." |
| Sender, Reply-To | After DATA | Nothing on their own | Sender is "the agent responsible for the actual transmission". Reply-To is where "the author of the message suggests that replies be sent" (RFC 5322 §3.6.2). Proton warns that headers "are not necessarily accurate: a sender can change them at will and are therefore not reliable" [S44]. |
| List-Id | After DATA | Nothing | A stable identifier for a list [S20]. RFC 2919 §8: it "SHOULD NOT be used as an indication of the authenticity of the message." |
| ARC sets | After DATA | ARC chain, if the sealer is trusted | RFC 8617 [S18] is "an authenticated "chain of custody"". Section 2.4: "If the evidence-supplying custodians can be trusted ...". Appendix A.2: "ARC is not a trust framework." RFC 9989 §7.4 (May 2026): "as of this document's publication, none of the methods have become widely used." |

**Blocks and allows are not symmetric.**
- A block can match an identity nobody authenticated. Matching a forged claim to be a blocked sender only refuses mail the user didn't want anyway.
- A third party can't get good mail refused by forging a blocked identity, because a forger controls only their own messages.
- Allow lists are the opposite: they must require authentication (DMARC pass) before trusting a From address.
- The risk with blocks is false matches on *shared* identities, not forgery.

**What Microsoft matches.** "Blocked sender lists and blocked domain lists in anti-spam policies inspect the From address only. This behavior is similar to Outlook Blocked Senders that use the From address." [S34, updated 2026-12-05].

### 3.2 Recommended keys, by stage

The user blocks from a message they saw. Derive the block keys only from that message's **header From**:
- **Exact address** (normalized, §3.4).
- **Domain**, if the user picks it. Store the domain the user chose, or its Organizational Domain if they chose "the whole company".

Never derive keys automatically from the Return-Path. ESP bounce domains are shared by many unrelated senders.

At **RCPT TO**:
- Match the MAIL FROM address against exact-address keys.
- Match the MAIL FROM domain, and each parent domain up to but not including the public suffix, against domain keys.
- This catches:
  - Individuals, whose mailbox provider normally uses their own address as the envelope sender. This is common practice, not a standard rule.
  - Brands that use their own bounce subdomain, such as `bounce.news.example.com` matching a block on `example.com`. M3AAWG recommends such aligned return paths [S25].
- Skip the null reverse-path. No DSN can result from refusing it anyway.

At **end of DATA**:
- Match each RFC5322.From address and domain, with parent domains, the same way.
- Optionally, if the user blocked a list, match its List-Id.
- An aligned DKIM d= adds nothing beyond the From domain. **Do not** match an unaligned d=, such as an ESP's shared signing domain.

Never match on:
- Display names.
- Reply-To or Sender, by default.
- Subject or body.

**Lists (best effort).**
- Lists usually rewrite From. RFC 9989 §7.4: "Some simply use the list's address, while others do per-address modifications ... e.g., bob@example.com turned into bob=example.com@user.somelist.example." M3AAWG's example is "john.jones=40dmarc.domain.tld@list.domain" [S27].
- So a block on a person won't match their list posts unless the rewritten local part is decoded, which is heuristic.
- To stop the list itself, block the list (List-Id or list address) and unsubscribe.
- A trusted ARC sealer's ARC-Authentication-Results can show the author's original domain. That is domain-level only, needs a list of trusted sealers, and is rarely deployed.

**Forwarded mail.**
- The envelope sender belongs to the forwarder. Google's advice to forwarders: "Change the envelope sender to reference your forwarding domain." [S31]
- So only the header From can match, and the refusal goes to the forwarder (§3.3).

### 3.3 Risks of each key

**False blocks**

| Key | Risk | Mitigation |
|---|---|---|
| Domain block on a shared domain (gmail.com, outlook.com, icloud.com, proton.me; ESP bounce or signing domains) | Refuses millions of unrelated senders | Offer domain blocks only for the author's Organizational Domain. Refuse public suffixes and large public mailbox domains, which need exact-address blocks. |
| Parent-domain matching | `example.com` also blocks `news.example.com`. That is usually intended: one organization. | Match only up to the Organizational Domain. Microsoft's Tenant Allow/Block List needs separate entries: "a block entry for contoso.com blocks only contoso.com; it doesn't block subdomains" [S35]. Our UI should say which it does. |
| Header-From match on list traffic | The refusal bounces to the list, and the list may unsubscribe the user. RFC 9989 §7.4: rejecting list mail "can cause the Mail Receiver's users to have their subscriptions to that mailing list canceled by the list software's automated handling of such rejections -- it looks to the list manager as though the recipient's email address is no longer working, so the address is automatically unsubscribed." RFC 3464 §1.1(c) names this purpose: "Allow mailing list exploders to automatically maintain their subscriber lists when delivery attempts repeatedly fail". | Tell the user that blocking a person refuses that person's list posts too. If they keep the list, consider dropping silently instead of refusing for list mail (List-Id present, MAIL FROM is the list's). The owner should decide. |
| Header-From match on forwarded mail | The refusal lands on the forwarder, which may bounce to a forged origin (backscatter it originates) and loses reputation. M3AAWG: forwarded accounts are "causing significant IP reputation damage and false positive issues when legitimate forwarded mail ends up getting blocked along with forwarded spam" [S28]. | Where the user set up forwarding into the service, treat it like list mail. |
| Splitting multi-account transactions (§1.4) | Delays the other accounts' copy by one retry | Split only across accounts, never within one. |
| `+tag` stripping (§3.4) | Over-matches at domains where "+" is a real part of the local part (rare) | Strip only for domains known to use subaddressing, or accept the rare over-block. Over-blocking only affects the same mailbox owner. |

**Evasion**
- New address or domain. Proton: "a determined sender can always change their email address to evade your block." [S45] A domain block survives address changes but not domain changes.
- VERP envelopes: exact envelope-address keys never match bulk mail. That is why keys come from the header From.
- Lookalike domains and display-name tricks: out of scope for blocking. The spam detector should handle them.
- The bounce itself tells the sender to rotate identities (§5.1). RFC 9989 §7.2 and RFC 7372 §5 warn that revealing the reason helps.

### 3.4 Normalization (before hashing)

- **Domain.** Lowercase it; RFC 5321 §2.4: "Mailbox domains follow normal DNS rules and are hence not case sensitive". Convert internationalized names to one form, either A-labels or U-labels (RFC 6531 permits both on the wire).
- **Local part.** RFC 5321 §2.4: it "MUST BE treated as case sensitive ... However, exploiting the case sensitivity of mailbox local-parts impedes interoperability and is discouraged." Case-folding for matching is a local policy that over-matches only the same domain's mailbox. Recommended.
- **Non-ASCII.** RFC 6530 §10.1 [S23]: "it is wise to support addresses in Normalized form, using at least Normalization Form NFC" and "the sender should not be depended upon to send the strings in normalized form."
- **Subaddress.** RFC 5233 §1 [S22]: subaddressing commonly adds "a 'separator character sequence', such as "+"" between 'user' and 'detail'. Match both the full address and the base address. Note RFC 5321 §2.3.11: "the local-part MUST be interpreted and assigned semantics only by the host specified in the domain part of the address". Stripping is a matching heuristic, never a routing decision.
- **What to hash.** Address keys hash the `local@domain` form after these steps. Domain keys hash the domain alone.

---

## 4. Privacy of server-side block lists in E2EE mail

### 4.1 What the server must do

- Refusing in-session means the server decides alone, in real time, for arbitrary senders, with the user offline.
- So some server-side component must be able to compute "is X blocked by U" for any X.
- Hence the server (or whoever runs it) can always test a guessed pair (U, X). Storage design can protect the list at rest and keep users apart; it cannot hide entries from a live operator who guesses them.

### 4.2 Design

1. **The readable list lives only on the user's devices.** It is end-to-end encrypted for sync, so the apps can show it and unblock. The server never stores it in a readable form.
2. **The server stores per-user tags.**
   - `tag = Trunc128(HMAC-SHA-256(K_u, kind || 0x00 || normalized_value))`, with `kind` ∈ {address, base-address, domain, list-id} (HMAC: RFC 2104 [S50]).
   - `K_u = HKDF(K_master, "block-tags-v1" || user_id)` (RFC 5869 [S51]).
   - `K_master` is held in a KMS/HSM or the enclave, never in the database.
   - A database or backup leak then yields random-looking tags. Per-user keys mean the same blocked sender has unrelated tags for different users, so the database shows no cross-user overlap.
3. **Use keyed hashes, not salted hashes.**
   - A salt stored next to its hash does not stop guessing, and email addresses are easy to guess.
   - FTC Office of Technology (2024-07-24) [S49], in a footnote citing Ed Felten: "hashing can be reversed when performed over common identifiers (like email addresses, phone numbers, IP Addresses, or Social Security Numbers)". And: "Because these sets are small, they are trivially reversible through guess and check".
   - The best candidate dictionary is the set of senders that ever mailed the user, and the server has seen those.
4. **Adding an entry.**
   - Simple path: the app sends the normalized value over the authenticated API. The key service computes the tag and the server discards the value.
   - Stronger path: use an OPRF (RFC 9497 [S52]: "the client learns the PRF output without learning anything about the PRF private key, and the server learns neither the PRF input nor output"). The server never sees the value at add time.
   - The OPRF gain is small, because the server can still compute tags for any sender it sees. It mainly hides pre-emptive blocks of senders that never wrote.
5. **Matching at SMTP time** costs at most about ten HMACs per transaction and account (address, base address, the domain and its parents, List-Id), plus a set lookup.
6. **Hide the list size and update timing.**
   - Pad each user's tag set to a size bucket (for example a power of two) with random tags.
   - Batch updates with jitter. An add right after a message from X otherwise points at X.
7. **Logs.** Record refusals as counters. Don't log the sender in plaintext next to a "blocked" decision, and keep retention short.
8. **Key rotation.** Re-derive `K_u`; the app re-uploads tags from its readable list.
9. **Spam detector.** Feeding block decisions to a shared spam detector (the owner's CO-110 item) is a separate cross-user disclosure that the per-user keys deliberately prevent. It needs its own design and consent.

Proton says its "filters run server-side" and that "Your allow list rules stay encrypted and protected" (blog, 2024-12-09) [S46]. Its documentation doesn't say how this is done, so it can't be used as a model.

### 4.3 What leaks regardless

- **Every delivery attempt.** The server sees client IP, HELO, MAIL FROM, RCPT TO, time and size. When matching after DATA it also sees the header From and the other headers. This is true whether or not the sender is blocked.
- **The decision.**
  - A refusal is visible to the server, the sending MTA (its logs and the DSN), the human sender or their ESP's dashboard, and for lists, the list manager.
  - "X is blocked by U" leaks each time X sends.
- **A membership oracle.** Whoever runs the matcher can test any guessed (U, X). A key service can rate-limit and audit queries, but it cannot tell a real SMTP lookup from a probe.
- **List size** (unless padded) and **update timing** (unless batched).
- **That the address is live.** An RCPT-time refusal confirms the mailbox exists, but a 250 would too (§5.1).

---

## 5. What major providers do when a user blocks a sender

| Provider | What happens to the blocked sender's mail | Is the sender told? | Source |
|---|---|---|---|
| Gmail | "After you block the sender, all future emails from them go to Spam." | No. The mail is accepted. | [S29] |
| Google Workspace (admin "Blocked senders") | "you're automatically rejecting messages from them"; "Blocked senders get this notice when their message is rejected." Updated 2026-12-03. | **Yes**: a rejection with optional custom text. Admin-level, not per user. | [S32] |
| Outlook.com, Outlook on the web, new Outlook | "Add any email address or domain to your blocked senders list to move these messages directly to your Junk Email folder." Junk is "automatically removed ... after 14 days". Lists hold "up to 10,000 addresses or domains". | No | [S33] |
| Classic Outlook / Exchange Online | "Classic Outlook moves any detected incoming message from senders in the Blocked Senders List to the Junk E-mail folder". "The blocked person can still send you mail". Exchange Online marks these with SFV:BLK and matches on From only. | No | [S33, S34] |
| Microsoft 365 admin Tenant Allow/Block List | One page: "marked as high confidence phishing and quarantined" [S35]. Another: "marked as **High confidence spam**", handled per policy [S34]. Microsoft's own pages disagree. | No (quarantine) | [S34, S35] |
| Apple (iOS, iPadOS and macOS 26) | "Emails from a blocked sender are automatically moved to Trash." The block list is shared across "all Apple devices signed in to the same Apple Account" (published February 2026). Mail on Mac offers "Mark as blocked mail, but leave it in my Inbox" or "Move it to the Trash". The device does the filtering. | No | [S36, S37] |
| Fastmail | "Mail sent from blocked senders and domains will automatically be moved to your Trash folder." The bounce feature was removed in 2009 and reject rules became silent discards in 2012, because of backscatter (§2). | No | [S38–S40] |
| Proton Mail | "Blocked messages will not appear in any folder, and senders are never notified that they are blocked." The list tab says "These emails will be dropped and not delivered", although the UI label reads "Block: Reject emails from specific senders or domains". On stalkers: "they won't be informed that they've been blocked". Messages sent while blocked "cannot be recovered". Proton's Sieve `reject` instead "Sends an email to the SMTP address of the sender with reason and discards this message instantly", which is a bounce sent after acceptance. | No (block list) | [S41–S44] |
| Tuta | Discard: "silently discarded and not even sent to your spam folder". Blocked senders "aren't informed" (blog, 2024-02-26). | No | [S47] |
| Yahoo | "anonymously add up to 1000 email address to your blocked list". The page doesn't say where blocked mail goes. | Not stated ("anonymously") | [S48] |

**Pattern.**
- No major consumer provider bounces a *user's* block. They file the mail in Spam, Junk or Trash, or drop it silently, and say the sender isn't told (Proton, Tuta, Yahoo).
- Only an *admin-level* block (Google Workspace) refuses with a notice.
- So our design would be unusual among consumer services, but it uses the standard tools: RFC 5429 "ereject" is the IETF-standard way for a user filter to refuse during SMTP.

### 5.1 Guidance against bouncing, and how to weigh it

The arguments against, with their sources:

1. **Backscatter** (RFC 7208 §2.5, RFC 9989 §7.2, Fastmail 2009 and 2012). This applies to bounces sent *after acceptance*. Refusing in-session removes it (§2); a small remainder comes from innocent relays and forwarders.
2. **"It confirms a valid address."**
   - RFC 5321 §6.2 [S1]: "accepting a message may trigger additional undesirable traffic by providing verification of the address".
   - Accepting confirms the address just as a refusal does. A missing mailbox would get 5.1.1 instead.
   - An exact-address block applies to a sender who already reached the user, so a refusal tells them nothing new about the address.
   - For a domain block, a new address at that domain learns the mailbox exists, but it would learn the same from a 250.
   - So bouncing adds no address-validity leak beyond acceptance.
3. **It tells the sender they are refused.**
   - RFC 9989 §7.2: revealing the reason "might give an attacker enough information to bypass those efforts on a later attempt". RFC 7372 §5 makes the same point about policy codes.
   - For spammers this is feedback to rotate identities. For a harasser, it tells them the user blocked them. That is why Proton, whose stalker page promises the sender "won't be informed", and other consumer providers keep blocks silent.
4. **Silent dropping has its own costs.**
   - RFC 5321 §6.2: "dropping mail without notification of the sender is permitted in practice. However, it is extremely dangerous and violates a long tradition and community expectations that mail is either delivered or returned."
   - RFC 9989 §7.2: a silent discard means "the SMTP server has to be programmed to give a false result, which can confound external debugging efforts."
   - M3AAWG/APWG (2015) [S26], on deleting after acceptance: "neither the sender nor the receiver knows the message was deleted." It recommends: "Deny or reject phishing messages where possible before accepting the email message."
5. **Bounces help end list mail.** M3AAWG Sender BCP v4.0 (2026-11-20) [S25]: "addresses should be removed from a list if they consistently bounce with any failure code or descriptive text over multiple consecutive campaigns ... at least two times over two weeks or more." A refused list sender should eventually stop. A silently dropped one never gets a signal and mails forever.

**How to weigh it.**
- For commercial and list senders, which is the cleanup flow's main target, an in-session bounce is better than silence. It is honest, it creates no backscatter, it doesn't confirm the address any more than accepting would, and well-run senders suppress the address.
- For spammers it makes little difference either way.
- The real cost is personal-safety cases. Any bounce, even with neutral text, tells a harasser the mail did not arrive. The neutral `5.7.1` text keeps it from saying the user blocked them.

---

## 6. Points for the owner

1. **Harassment.** A bounce tells a harasser their mail did not arrive. Proton's stalker guidance relies on silence. Should a later option allow a silent block, for safety cases only? The default stays as the owner decided: refuse and bounce. Answered 2026-12-10: asked whether a person's block should be quiet, the owner chose "Bounce everyone" (CO-111), so entry 19 refuses every block, a person's included, with the same neutral text.
2. **Lists.** Refusing list posts can unsubscribe the user from the whole list (RFC 9989 §7.4). Pairing "unsubscribe and block" in the cleanup flow fits. Blocking one person on a list the user keeps may be better as a silent drop.
3. **Multi-account transactions.** Is one account per transaction (a `452 4.5.3` deferral, delaying the extra copies) acceptable? The alternative is a self-generated DSN to SPF-authenticated senders only.
4. **Domain blocks on public mailbox domains** should be refused in the UI. Only exact addresses can be blocked there.

---

## Sources

RFCs and drafts. Text from rfc-editor.org and datatracker.ietf.org, local copies kept with the research, outside the repository.
- [S1] RFC 5321, Simple Mail Transfer Protocol, J. Klensin, October 2008. https://www.rfc-editor.org/rfc/rfc5321
- [S2] draft-ietf-emailcore-rfc5321bis-45, Simple Mail Transfer Protocol, J. Klensin, 2 December 2026. IESG-approved and in the RFC Editor queue ("Awaiting Editor Assignment"), checked 2026-12-10. §6.2 now reads "seriously fraudulent, pose a significant risk, or are otherwise inappropriate"; §4.5.3.1.8 is unchanged. https://datatracker.ietf.org/doc/draft-ietf-emailcore-rfc5321bis/
- [S3] RFC 3463, Enhanced Mail System Status Codes, G. Vaudreuil, January 2003. https://www.rfc-editor.org/rfc/rfc3463
- [S4] RFC 7372, Email Authentication Status Codes, M. Kucherawy, September 2014. https://www.rfc-editor.org/rfc/rfc7372
- [S5] RFC 2034, SMTP Service Extension for Returning Enhanced Error Codes, N. Freed, October 1996. https://www.rfc-editor.org/rfc/rfc2034
- [S6] IANA, Simple Mail Transfer Protocol (SMTP) Enhanced Status Codes Registry, last updated 2024-12-06. https://www.iana.org/assignments/smtp-enhanced-status-codes/
- [S7] RFC 3461, SMTP Service Extension for Delivery Status Notifications (DSNs), K. Moore, January 2003. https://www.rfc-editor.org/rfc/rfc3461
- [S8] RFC 3464, An Extensible Message Format for Delivery Status Notifications, K. Moore and G. Vaudreuil, January 2003. https://www.rfc-editor.org/rfc/rfc3464
- [S9] RFC 5429, Sieve Email Filtering: Reject and Extended Reject Extensions, A. Stone (ed.), March 2009. https://www.rfc-editor.org/rfc/rfc5429
- [S10] RFC 2033, Local Mail Transfer Protocol, J. Myers, October 1996. https://www.rfc-editor.org/rfc/rfc2033
- [S11] draft-hall-prdr-00, SMTP Service Extension for Per-Recipient Data Responses (PRDR), E. Hall, April 2007 (expired). https://datatracker.ietf.org/doc/draft-hall-prdr
- [S15] RFC 7208, Sender Policy Framework (SPF), S. Kitterman, April 2014. https://www.rfc-editor.org/rfc/rfc7208
- [S16] RFC 9989, Domain-Based Message Authentication, Reporting, and Conformance (DMARC), T. Herr and J. Levine (eds.), May 2026; obsoletes RFC 7489 and RFC 9091. Reporting is in RFC 9990 and RFC 9991 (May 2026). https://www.rfc-editor.org/rfc/rfc9989
- [S17] RFC 6376, DomainKeys Identified Mail (DKIM) Signatures, September 2011. https://www.rfc-editor.org/rfc/rfc6376
- [S18] RFC 8617, The Authenticated Received Chain (ARC) Protocol, July 2019, Experimental. https://www.rfc-editor.org/rfc/rfc8617
- [S19] RFC 5322, Internet Message Format, P. Resnick (ed.), October 2008. https://www.rfc-editor.org/rfc/rfc5322
- [S20] RFC 2919, List-Id, R. Chandhok and G. Wenger, March 2001. https://www.rfc-editor.org/rfc/rfc2919
- [S21] RFC 3834, Recommendations for Automatic Responses to Electronic Mail, K. Moore, August 2004. https://www.rfc-editor.org/rfc/rfc3834
- [S22] RFC 5233, Sieve Email Filtering: Subaddress Extension, January 2008. https://www.rfc-editor.org/rfc/rfc5233
- [S23] RFC 6530, Overview and Framework for Internationalized Email, February 2012. https://www.rfc-editor.org/rfc/rfc6530 (and RFC 6531, SMTPUTF8, February 2012)
- [S50] RFC 2104, HMAC: Keyed-Hashing for Message Authentication, February 1997. https://www.rfc-editor.org/rfc/rfc2104
- [S51] RFC 5869, HMAC-based Extract-and-Expand Key Derivation Function (HKDF), May 2010. https://www.rfc-editor.org/rfc/rfc5869
- [S52] RFC 9497, Oblivious Pseudorandom Functions (OPRFs) Using Prime-Order Groups, December 2023. https://www.rfc-editor.org/rfc/rfc9497

MTA documentation:
- [S12] Exim specification, chapter "Access control lists": PRDR and `acl_smtp_data_prdr`, current edition, read 2026-12-10. https://www.exim.org/exim-html-current/doc/html/spec_html/ch-access_control_lists.html
- [S13] Postfix postconf(5), `smtpd_delay_reject`. https://www.postfix.org/postconf.5.html#smtpd_delay_reject. postfix.org refused automated fetches, so the text was read from the Postfix source mirror: https://github.com/vdukhovni/postfix/blob/master/postfix/proto/postconf.proto
- [S14] Postfix Backscatter Howto. https://www.postfix.org/BACKSCATTER_README.html. Read from the same mirror: postfix/README_FILES/BACKSCATTER_README.
- [S24] D. J. Bernstein, Variable Envelope Return Paths, 1997-02-01. https://cr.yp.to/proto/verp.txt

M3AAWG:
- [S25] M3AAWG Sender Best Common Practices, Version 4.0, updated November 20, 2026. The bounce section is identical to the August 2026 edition. https://www.m3aawg.org/sites/default/files/doc_files/m3aawg-sender-best-common-practices-updated-nov-20--2026.pdf
- [S26] M3AAWG/APWG, Anti-Phishing Best Practices for ISPs and Mailbox Providers, Version 2.01, June 2015. https://www.m3aawg.org/sites/default/files/legacy/M3AAWG_AWPG_Anti_Phishing_Best_Practices-2015-06.pdf
- [S27] M3AAWG Email Authentication Recommended Best Practices, September 2020. https://www.m3aawg.org/sites/default/files/doc_files/m3aawg-email-authentication-recommended-best-practices-09-2020.pdf
- [S28] M3AAWG Email Forwarding Best Common Practices, Version 2, March 2015. https://www.m3aawg.org/sites/default/files/legacy/document/M3AAWG_Email_Forwarding_BCPs_Ver2-2015-03.pdf

Providers. Pages without a date were read 2026-12-10.
- [S29] Gmail Help, "Block an email address in Gmail". https://support.google.com/mail/answer/8151
- [S30] Gmail Help, "Fix bounced or rejected emails". https://support.google.com/mail/answer/6596
- [S31] Gmail Help, "Best practices for forwarding email to Gmail". https://support.google.com/mail/answer/175365
- [S32] Google Workspace Admin Help, "Block messages from an email address or domain", last updated 2026-12-03 (formerly support.google.com/a/answer/2364632). https://knowledge.workspace.google.com/admin/gmail/advanced/block-messages-from-an-email-address-or-domain
- [S33] Microsoft Support, "Block or unblock senders in Outlook". https://support.microsoft.com/en-us/outlook/mail/block-or-unblock-senders-in-outlook
- [S34] Microsoft Learn, "Create blocklists for inbound email in Microsoft 365", updated 2026-12-05. https://learn.microsoft.com/en-us/defender-office-365/create-block-sender-lists-in-office-365
- [S35] Microsoft Learn, "Allow or block email using the Tenant Allow/Block List", updated 2026-12-05. https://learn.microsoft.com/en-us/defender-office-365/tenant-allow-block-list-email-spoof-configure
- [S36] Apple Personal Safety User Guide, "Block, screen, and filter communications", published February 2026. https://support.apple.com/guide/personal-safety/block-screen-and-filter-communications-ipsac1e87c54/web
- [S37] Apple Mail User Guide for Mac, "Change Blocked settings in Mail on Mac". https://support.apple.com/guide/mail/change-blocked-settings-mlhle407d4a3/mac
- [S38] Fastmail Help, "Filters & Rules". https://www.fastmail.help/hc/en-us/articles/1500000278122-Filters-Rules
- [S39] Fastmail blog, "Removal of "bounce" feature from web interface", Rob Mueller, 2009-04-15. https://www.fastmail.com/blog/removal-of-bounce-feature-from-web-interface/
- [S40] Fastmail blog, "All reject rules now silent discards, vacation reply requires spam protection", Rob Mueller, 2012-04-24. https://www.fastmail.com/blog/all-reject-rules-now-silent-discards-vacation-reply-requires-spam-protection/
- [S41] Proton Support, "How to block unwanted emails in Proton Mail". https://proton.me/support/block-sender
- [S42] Proton Support, "Spam, block, and allow lists". https://proton.me/support/spam-filtering
- [S43] Proton Support, "How to block email stalkers". https://proton.me/support/email-stalkers
- [S44] Proton Support, "Sieve filter (advanced custom filters)". https://proton.me/support/sieve-advanced-custom-filters
- [S45] Proton blog, "How to block emails", 2023-07-07. https://proton.me/blog/how-to-block-emails
- [S46] Proton blog, "How to whitelist an email address", 2024-12-09. https://proton.me/blog/how-to-whitelist-an-email-address
- [S47] Tuta blog, "How to block emails on Gmail, Outlook, Yahoo and Tuta Mail", 2024-02-26. https://tuta.com/blog/how-to-block-emails
- [S48] Yahoo Help, "Block and unblock email addresses in New Yahoo Mail". https://help.yahoo.com/kb/SLN36701.html

Regulator:
- [S49] FTC Office of Technology, "No, hashing still doesn't make your data anonymous", 2024-07-24. https://www.ftc.gov/policy/advocacy-research/tech-at-ftc/2024/07/no-hashing-still-doesnt-make-your-data-anonymous
