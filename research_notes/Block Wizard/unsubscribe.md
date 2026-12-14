# Automatic unsubscribe in a mail client: standards, provider rules, client practice, safety

Research notes, 2026-12-10. All sources retrieved 2026-12-10 unless a date is given. Raw copies were kept with the research, outside the repository. Text in quotation marks is copied exactly from the source. "Recommendation" marks our own advice, which no standard or provider requires.

**Checked again for entry 19 (2026-12-10).** Every RFC number, section and quote here was checked against the RFC's text. The providers' rules in section 2 and the mail apps' behaviour in section 3 were read from their pages on 2026-12-10; where a page's local copy didn't hold the quoted words, often because the page builds its text with scripts, the quote was not checked again. Entry 19 rests on the RFCs here, not on those quotes.

Context: the Block Wizard (owner CO-110). The user marks a sender "unsubscribe and block". The app then sends the unsubscribe in the background, from the user's address, and refuses later mail from that sender.

---

## 0. Bottom line

The rules below follow from sections 1 to 5. A rule marked (R) is our recommendation.

1. **Consent and eligibility.** Send nothing until the user picks "unsubscribe and block" for that sender. RFC 8058 says a receiver "MUST NOT perform a POST on the HTTPS URI without user consent". Act only on mail that passed the spam and phishing filter. Gmail, Outlook.com, Fastmail and Yahoo all gate their unsubscribe buttons on spam verdicts or on sender reputation. (R) Also require that the mail came from a list the user has received before, and that it was addressed to the user.
2. **Header integrity.** Require exactly one List-Unsubscribe field (RFC 2369: "There MUST be no more than one of each field"). For one-click, also require exactly one List-Unsubscribe-Post field. Parse them by RFC 2369's rules.
3. **Authentication.** For one-click, a DKIM signature that verified at delivery must list both fields in its h= tag (RFC 8058 §4). For mailto, it must list List-Unsubscribe. (R) That signature's d= must also be DMARC-aligned with the From domain (RFC 9989), or, for discussion lists, with the List-Id domain.
4. **Use one-click when the sender offers it.** That means List-Unsubscribe-Post is exactly `List-Unsubscribe=One-Click` and the field has an https URI. Send `POST` with the body `List-Unsubscribe=One-Click` (form-urlencoded, as Gmail and Yahoo document it) to the first https URI.
   - Send no cookies, authorization or other context (RFC 8058).
   - Do not follow redirects, and validate TLS.
   - Connect only to public IP addresses.
   - Send from the server or a privacy-network exit, never from the user's device.
   - (R) Use the newest message of each list, and send one request per list.
5. **Mailto only as a fallback, and only under the same checks.**
   - Send to the one address in the URI. Take only the subject and body from the URI (RFC 6068).
   - Send plain text from the exact address that received the mail.
   - Never send the request to From, Reply-To or Sender (RFC 3834 §4).
6. **Never** send a GET to an https URI that has no List-Unsubscribe-Post (it leads to a confirmation page, RFC 8058 §1). **Never** follow links in the body (Gmail does not either, and those links leak tracking data).
7. **Retries.** (R) Retry timeouts, 408, 429 and 5xx responses with backoff for about 48 hours. Treat 3xx and other 4xx responses as failures. Then fall back to mailto, or to block only.
8. **Logging.** (R) Record the consent, every check, the method, the target (token encrypted), the egress used and each result. Watch for list mail after 2 days (Gmail and Yahoo rule) and after 10 business days (CAN-SPAM, CASL).
9. **Senders that fail the checks are blocked only.** Refuse their mail at SMTP time, never by a bounce after accepting it (RFC 5321 §6.2). Make no contact with them, and feed the spam detector.
   - An https-only list gets, at most, a "visit the unsubscribe page" choice the user takes by hand.
   - Gmail tells senders to "Automatically unsubscribe recipients who have multiple bounced messages". The refusals therefore also unsubscribe the user from senders that follow that advice.

---

## 1. The standards

### 1.1 RFC 2369, July 1998: List-Unsubscribe with mailto and http(s)

URL: https://www.rfc-editor.org/rfc/rfc2369 (Standards Track; no errata found at https://www.rfc-editor.org/errata_search.php?rfc=2369)

- The field: "The List-Unsubscribe field describes the command (preferably using mail) to directly unsubscribe the user (removing them from the list)." (§3.2)
- Several URIs, in order of preference: "A list of multiple, alternate, URLs MAY be specified by a comma-separated list of angle-bracket enclosed URLs. The URLs have order of preference from left to right. The client application should use the left most protocol that it supports, or knows how to access by a separate application. … The client should only use one of the available URLs for a command, using another only if the first one used failed." (§2)
- Parsing that clients MUST follow (§2): "To allow for future extension, client applications MUST follow the following guidelines …":
  - "1) Except where noted for specific fields, if the content of the field (following any leading whitespace, including comments) begins with any character other than the opening angle bracket '<', the field SHOULD be ignored."
  - "2) Any characters following an angle bracket enclosed URL SHOULD be ignored, unless a comma is the first non-whitespace/comment character after the closing angle bracket."
  - "3) If a sub-item (comma-separated item) within the field is not an angle-bracket enclosed URL, the remainder of the field (the current, and all subsequent, sub-items) SHOULD be ignored."
  - Whitespace: "client applications should treat any whitespace, that might be inserted by poorly behaved MTAs, as characters to ignore."
- Count: "There MUST be no more than one of each field present in any given message." And: "These fields MUST only be generated by mailing lists, not end users." (§3)
- Mailto as the baseline: "MTAs generating the header fields SHOULD usually include a mailto based command, in addition to any other protocols used". (§1)
- Client safety (§5): "It is required that the user have a chance to confirm any action before it is executed. In the case of mailto, it may be appropriate to create the correctly formatted message without sending it, allowing the user to see exactly what is happening and giving the user the opportunity to approve or discard the message before it is sent." And: "Mail client applications should not support list header field URLs which could compromise the security of the user's system. This includes the "file://" URL type …"
- Forgery was considered minor in 1998: "There may be concern with multiple fields being inserted or headers being forged, but these are problems inherent in Internet email … Further, the implications are relatively harmless." RFC 8058 later required DKIM for exactly this reason.

### 1.2 RFC 8058, January 2017: one-click with List-Unsubscribe-Post

URL: https://www.rfc-editor.org/rfc/rfc8058 (Standards Track; J. Levine, T. Herkula)

Why it exists (§1): "anti-spam software often fetches all resources in mail header fields automatically, without any action by the user … To prevent accidental unsubscriptions, senders return landing pages with a confirmation step to finish the unsubscribe request." It goes on: "A receiving system can process an unsubscription request in the background without further interaction and know that it can be fully processed by the mail sender's system."

Sender requirements (§3.1):
- "The List-Unsubscribe header field MUST contain one HTTPS URI. It MAY contain other non-HTTP/S URIs such as MAILTO:. The List-Unsubscribe-Post header MUST contain the single key/value pair "List-Unsubscribe=One-Click". As described below, the message MUST have a valid DomainKeys Identified Mail (DKIM) signature that covers at least the List-Unsubscribe and List-Unsubscribe-Post headers."
- "The URI in the List-Unsubscribe header MUST contain enough information to identify the mail recipient and the list from which the recipient is to be removed … one-click has no way to ask the user what address or from what list the user wishes to unsubscribe."
- "The POST request MUST NOT include cookies, HTTP authorization, or any other context information. The unsubscribe operation is logically unrelated to any previous web activity, and context information could inappropriately link the unsubscribe to previous activity."
- "The URI SHOULD include an opaque identifier or another hard-to-forge component …"
- "The mail sender MUST NOT return an HTTPS redirect, since redirected POST actions have historically not worked reliably, and many browsers have turned redirected HTTP POSTs into GETs."

Receiver requirements (§3.2):
- "A mail receiver can do a one-click unsubscription by performing an HTTPS POST to the HTTPS URI in the List-Unsubscribe header. It sends the key/value pair in the List-Unsubscribe-Post header as the request body."
- "The POST content SHOULD be sent as 'multipart/form-data' [RFC7578] or MAY be sent as 'application/x-www-form-urlencoded'." Gmail's and Yahoo's sender documents both show the urlencoded form, with `Content-Length: 26`.
- "The mail receiver MUST NOT perform a POST on the HTTPS URI without user consent. When and how the user consent is obtained is not part of this specification."

DKIM coverage (§4):
- "senders MUST apply at least one valid DKIM signature to the message."
- "The List-Unsubscribe and List-Unsubscribe-Post headers MUST be covered by the signature and included in the "h=" tag of a valid DKIM-Signature header field."
- "If the message does not have the required DKIM signature, the mail receiver SHOULD NOT offer a one-click unsubscribe for that message."
- RFC 8058 does **not** require the signing domain to be aligned with From. Alignment is our added rule.

Syntax (§5): `list-unsubscribe-post = "List-Unsubscribe-Post:" 0*1WSP postarg CRLF` and `postarg = "List-Unsubscribe=One-Click"`. ABNF strings are case-insensitive, so match without regard to case. Always send the canonical body.

Security considerations (§6):
- "The content of the List-Unsubscribe-Post header is limited to a single known key/value pair to prevent an attacker from creating malicious messages where the POST operation could simulate a user filling in an arbitrary form on a victim website."
- "The unsubscribe operation provides a strong hint to the mailer that the address to which the message was sent was valid, and could in principle be used as a way to test whether an email address is valid."
- "This specification allows anyone with access to a message to unsubscribe the recipient of the message".
- "The List-Unsubscribe header can contain a plaintext or encoded version of the recipient address". Logs must therefore treat the URI as personal data.

Example (§8.1):
```
List-Unsubscribe: <https://example.com/unsubscribe/opaquepart>
List-Unsubscribe-Post: List-Unsubscribe=One-Click

POST /unsubscribe/opaquepart HTTP/1.1
Host: example.com
Content-Type: application/x-www-form-urlencoded
Content-Length: 26

List-Unsubscribe=One-Click
```

Errata (https://errata.rfc-editor.org/rfc8058), all in §8.3. EID 5559 (verified 2018-11-26) fixes the request target to `/unsubscribe.html/opaque123456789`. EIDs 5117 and 8927 (both verified 2026-05-28) fix the multipart boundary parameter to `boundary=-FormBoundaryjWmhtjORrn`. If you send multipart, build the boundary per RFC 7578, not from that example.

### 1.3 Other standards the rules depend on

**DKIM, RFC 6376 (September 2011)**, https://www.rfc-editor.org/rfc/rfc6376
- Extra header fields (§8.15): "an agent would be incorrect to infer that all instances of a header field are signed just because one is." And: "A genuine signature from the domain under attack can be obtained by legitimate means, but extra header fields can then be added, either by interception or by replay."
- Oversigning (§5.4.2): "The Signer MAY include more instances of a header field name in "h=" than there are actual corresponding header fields so that the signature will not verify if additional header fields of that name are added." §5.4 explains: "This allows Signers to explicitly assert the absence of a header field; if that header field is added later, the signature will fail."
- Signing order: a signer "MUST sign the physically last instance of that header field" (§5.4.2), and "those header fields are always signed from the bottom up" (§4.2). A second List-Unsubscribe field added above the signed one is not covered. A client that reads the first instance can therefore be fooled. Hence the exactly-one rule.
- Replay (§8.6): "a spammer sends a piece of spam through an MTA that signs it … and then re-sends that message to a large number of intended recipients." A one-click on replayed mail unsubscribes the original recipient, not our user. Hence the addressed-to-user rule.

**DMARC, RFC 9989 (May 2026; obsoletes RFC 7489 and 9091)**, https://www.rfc-editor.org/rfc/rfc9989
- "Domains are said to be in "relaxed alignment" if they have the same Organizational Domain … domains are in "strict alignment" if and only if they are identical." (§1; table in §4.4)
- "A DMARC pass for a message indicates only that the use of the Author Domain has been validated for that message as authorized by the Domain Owner." In other words, a pass proves who sent the mail, not that the mail is wanted.

**Authentication-Results, RFC 8601 (May 2019)** https://www.rfc-editor.org/rfc/rfc8601, **and RFC 6008** https://www.rfc-editor.org/rfc/rfc6008
- Our MTA verifies DKIM at delivery. The unsubscribe may run days later, after the key has been rotated. So the stored verdict must be trusted, from our own MTA only. RFC 8601 §5 says an MTA "MUST delete any discovered instance of this header field that claims, by virtue of its authentication service identifier, to have been added within its trust boundary but that did not come directly from another trusted MTA."
- RFC 6008 adds the `header.b` item. It names which DKIM-Signature passed, so the client can read that signature's h= list.

**mailto, RFC 6068 (October 2010)**, https://www.rfc-editor.org/rfc/rfc6068
- §3: "Originator fields like From and Date, fields related to routing (Apparently-To, Resent-*, etc.), trace fields, and MIME header fields (MIME-Version, Content-*), when present in the URI, MUST be ignored."
- §4: "The user agent interpreting a 'mailto' URI SHOULD NOT create a message if any of the header fields are considered dangerous; it MAY also choose to create a message with only a subset of the header fields given in the URI. Only a limited set of header fields such as Subject and Keywords, as well as Body, are believed to be both safe and useful in the general case."
- §7: "a mail client SHOULD NOT send a message based on a 'mailto' URI without first disclosing and showing to the user the full message that will be sent (including all header fields that were specified by the 'mailto' URI), fully decoded, and asking the user for approval to send the message as electronic mail." Its list of harms includes "mail that identifies the sender to an unwanted third party;" and "mail that causes a financial charge to be incurred by the sender;".

**HTTP, RFC 9110 (June 2022)**, https://www.rfc-editor.org/rfc/rfc9110. On 301 and 302 (§15.4.2, §15.4.3): "For historical reasons, a user agent MAY change the request method from POST to GET for the subsequent request." A followed redirect can therefore turn the POST into exactly the GET that RFC 8058 was written to avoid.

**Automatic responses, RFC 3834 (August 2004)**, https://www.rfc-editor.org/rfc/rfc3834. The owner's words call the unsubscribe "an automatic reply". It must not be a reply to the message's From or Reply-To.
- §4: "The Reply-To field SHOULD NOT be used as the destination for automatic responses from Personal or Group Responders." And: "the From field SHOULD NOT be used as a destination for automatic responses."
- §2: "a responder MAY ignore any subject message with a List-* field".
- §5.2: "The Auto-Submitted header field SHOULD NOT be supplied for messages that were manually submitted by a human." "auto-replied … SHOULD be used on messages sent in direct response to another message by an automatic process". Our case is a request the user started and software sent, which is a grey area. Decide whether to label it, then test it against the main list managers.

**SMTP, RFC 5321 (October 2008)**, https://www.rfc-editor.org/rfc/rfc5321, §6.2: "If they cannot be delivered, and cannot be rejected by the SMTP server during the SMTP transaction, they should be "bounced" … In today's world … in which accepting a message may trigger additional undesirable traffic by providing verification of the address, those principles may not be practical." It follows that blocked senders should be refused during the SMTP transaction. A bounce sent after acceptance goes to the envelope sender, which is often forged (backscatter).

**Expired draft: wrong recipient**, draft-ietf-mailmaint-wrong-recipient-05 (30 November 2025; expired 3 June 2026), https://datatracker.ietf.org/doc/draft-ietf-mailmaint-wrong-recipient/
- It would update RFC 8058 with `postarg =/ "Wrong-Recipient=One-Click"`. A client must therefore never treat any List-Unsubscribe-Post value as an unsubscribe. It must check for exactly `List-Unsubscribe=One-Click`.
- It also offers the option only "if the email is reasonably assured to not be spam."

### 1.4 What a compliant client must and must not do

| Rule | Source |
|---|---|
| MUST NOT POST without user consent | RFC 8058 §3.2 |
| POST carries no cookies, HTTP authorization or other context | RFC 8058 §3.1, §6 |
| SHOULD NOT offer one-click unless a valid DKIM signature covers both fields | RFC 8058 §4 |
| Body is the single key/value pair; multipart SHOULD, urlencoded MAY | RFC 8058 §3.2, §5 |
| MUST follow RFC 2369's parsing guidelines (angle brackets, commas, whitespace) | RFC 2369 §2 |
| Use the leftmost supported URI; use another only if the first failed | RFC 2369 §2 |
| Let the user confirm actions; for mailto, ideally show the message | RFC 2369 §5; RFC 6068 §7 |
| Don't support dangerous URI schemes (file:) | RFC 2369 §5 |
| mailto: MUST ignore originator, routing, trace and MIME hfields; only Subject, Keywords and Body are safe in general | RFC 6068 §3, §4 |
| Don't follow redirects (senders MUST NOT send them; redirects can turn POST into GET) | RFC 8058 §3.1; RFC 9110 §15.4.3 |

The tension: RFC 2369 and RFC 6068 assume the user approves each message, while a background flow sends without a per-message prompt. RFC 8058 leaves "when and how" consent is obtained to the client. Our resolution:
- The "unsubscribe and block" confirmation states what will be sent. For mailto that is the from address, the to address, the subject and the body. Proton's client shows exactly these.
- The activity log shows it again afterwards.

---

## 2. Mailbox providers' bulk-sender rules (2024 onward)

### 2.1 Summary

| Provider | Applies to | One-click (RFC 8058) | mailto | Honor within | Enforcement |
|---|---|---|---|---|---|
| Gmail | More than 5,000 messages a day to personal Gmail, from 1 Feb 2024; senders that already had a body unsubscribe link had until 1 Jun 2024 | Required for marketing and subscribed mail | "doesn't meet" the requirement | 48 hours | From Nov 2025, temporary and permanent rejections for failed requirements. A missing one-click means "Delivery support or mitigations unavailable" and no rejection |
| Yahoo and AOL | "Bulk" senders (no number given), from Feb 2024; unsubscribe enforced from June 2024 | "highly recommended" | "acceptable" | 2 days | Spam folder or rejection |
| Microsoft (Outlook.com, Hotmail, Live) | More than 5,000 a day, from 5 May 2025 | Not required. "Functional Unsubscribe Links" is a recommendation | n/a | none stated | 550 5.7.515 for authentication failures |
| Apple iCloud Mail | Bulk mail (no number given) | Not named. "Offer an unsubscribe link" | n/a | "as soon as possible" | "If not, the email will be rejected." |
| GMX / WEB.DE (1&1 Mail & Media) | Newsletters and promotional mail | "Ideally" RFC 8058, which shows a button | A reply address is the fallback | none stated | DKIM aligned with From is mandatory |

### 2.2 Exact text

**Gmail**: Email sender guidelines, https://support.google.com/a/answer/81126
- "Starting February 1, 2024, email senders who send more than 5,000 messages per day to Gmail accounts must meet the requirements in this section."
- "For direct email, the domain in the sender's From: header must be aligned with either the SPF domain or the DKIM domain. This is required to pass DMARC alignment."
- "Marketing messages and subscribed messages must support one-click unsubscribe, and include a clearly visible unsubscribe link in the message body."
- Gmail recommends further options to senders that "should not replace one-click unsubscribe". One of them: "Automatically unsubscribe recipients who have multiple bounced messages."

**Gmail**: Email sender guidelines FAQ, https://support.google.com/a/answer/14229414
- "Starting November 2025, Gmail is ramping up its enforcement on non-compliant traffic. Messages that fail to meet the email sender requirements will experience disruptions, including temporary and permanent rejections."
- Enforcement table: "Marketing and promotional messages are missing one-click unsubscribe — Delivery support or mitigations unavailable". "Unsubscribe requests aren't honored within 48 hours — Delivery support or mitigations unavailable".
- "we recommend that you fulfill unsubscribe requests within 48 hours".
- "Senders that already include an unsubscribe link in their messages have until June 1, 2024 to implement one-click unsubscribe in all commercial, promotional messages."
- "We don't automatically reject messages or mark messages as spam when they don't meet the one-click unsubscribe requirements".
- "We'll continue to support mailto links but they don't meet our one-click unsubscribe requirement. … include one HTTPS URL in the List-unsubscribe: header."
- "One-click unsubscribe links that link to a landing or other type of web page don't comply with RFC 8058."
- Q: "If the List-unsubscribe: header is missing, do you check the message body for a one-click unsubscribe link?" A: "No."
- "the recipient can be removed only from the mailing list associated with the message."
- "Although we require bulk senders to set up both SPF and DKIM authentication, only one of these needs to be aligned". "DMARC alignment isn't required for forwarded or mailing list messages". So a compliant sender may have an aligned SPF but an unaligned DKIM signature, and our aligned-DKIM rule (section 0, item 3) will miss some legitimate one-click senders. That is the price of the rule, and see section 6.
- Gate on the button: "unsubscribe buttons or links are displayed at the top of messages (next to the sender name) only for messages that pass Google's automated eligibility checks. Messages must comply with sender requirements and implement correct one-click unsubscribe headers".

**Yahoo**: Sender Requirements & Recommendations, https://senders.yahooinc.com/best-practices/
- Bulk senders: "Implement a functioning list-unsubscribe header, which supports one-click unsubscribe for marketing and subscribed messages". "The Post (RFC 8058) method is highly recommended". "The mail-to: method is acceptable". "Have a clearly visible unsubscribe link in the email body - this may direct to a preference page". "Honor unsubscribes within 2 days".
- Authentication: "Publish a valid DMARC policy with at least p=none - DMARC must pass". "Relaxed alignment is acceptable".

**Yahoo**: FAQs, https://senders.yahooinc.com/faqs/. "Enforcement of the List-Unsubscribe policy will begin in June 2024." "If the unsubscribe is not honored in 2 days, then it would not meet the requirement." On the button: "If you have correctly set up the List-Unsubscribe header (according to RFC 8058), and we see sufficient reputation and engagement for your sending email address." "These requirements apply for all domains and consumer email brands hosted by Yahoo Mail."

**Yahoo**: Subscription Hub, https://senders.yahooinc.com/subhub/. Criteria to appear: "Support one click unsubscribe (RFC 8058) method", "Or support "mailto" unsubscribe method (RFC 2369)", and "We must see sufficient reputation and engagement for the sending email address."

**Microsoft**: "Strengthening Email Ecosystem: Outlook's New Requirements for High‐Volume Senders", published 2 April 2025, updated 29 and 30 April 2025, https://techcommunity.microsoft.com/blog/microsoftdefenderforoffice365blog/strengthening-email-ecosystem-outlook%E2%80%99s-new-requirements-for-high%E2%80%90volume-senders/4399730
- SPF, DKIM and DMARC are required, with DMARC "At least p=none and align with either SPF or DKIM (preferably both)." Rejections read "550; 5.7.515 Access denied, sending domain [SendingDomain] does not meet the required authentication level." starting 5 May 2025.
- Listed under "Additional Email Hygiene Recommendations": "Functional Unsubscribe Links: Provide an easy, clearly visible way for recipients to opt out of further messages, particularly for marketing or bulk mail." FAQ: "It's a link placed in your email that allows recipients to quickly opt out of future mail. It should be easy to find and reliable when clicked."
- No later Microsoft change requiring RFC 8058 was found as of 2026-12-10.

**Apple**: "Postmaster information for iCloud Mail", published 25 February 2025, https://support.apple.com/en-us/102322. "All requirements must be met in order to send a bulk email. If not, the email will be rejected." "Offer an unsubscribe link, so that the recipient can unsubscribe immediately." "Honor unsubscribe requests as soon as possible." "The sending domain must publish their Domain-based Message Authentication, Reporting, and Conformance (DMARC) policy."

**GMX / WEB.DE**: "Requirements and Recommendations", https://postmaster.gmx.com/en/requirements-and-recommendations
- "the use of a valid DKIM signature is mandatory. An essential component is DKIM alignment. The DKIM domain must match the sender domain (RFC 5322.From) - at least in "relaxed" mode."
- "Every email must contain an easily accessible and understandable unsubscribe option. Ideally, the newsletter should comply with the RFC 8058. standard. If this is the case, an unsubscribe button can be displayed automatically. If the standard is not met, a valid reply address must be provided as an alternative for unsubscribing."

### 2.3 How much list mail carries one-click headers?

No mailbox provider publishes this number, and we found no peer-reviewed measurement. The only public numbers come from vendors:
- InboxEagle, "List-Unsubscribe Header: Does It Actually Reduce Spam Rates?" (published 22 April 2026, updated 3 December 2026), https://www.inboxeagle.com/blog/list-unsubscribe-headers-spam-rates/. Its own dataset of 750,295 emails from 19,797 brands found that 94.9% of brands (18,780) had a List-Unsubscribe header, with no study window given. It **does not** report the share with List-Unsubscribe-Post.
- unspam.email (updated 30 October 2026), https://unspam.email/articles/list-unsubscribe-header: "only 14% of senders pass the one-click List-Unsubscribe requirement". The sample is mail sent to its testing tool, which is self-selected, and no method is given. This is weak evidence.
- Reading: List-Unsubscribe is close to universal among brands, but the one-click share is unknown. Gmail and Yahoo have required it of bulk senders since June 2024, so large senders very likely carry it. Measure it in our own inbound mail, counting messages with both fields, a covering signature and an aligned signature, before deciding fallbacks.

---

## 3. How major mail apps implement unsubscribe

### Gmail (web, Android, iOS)
- Per message ("Unsubscribe from an email", https://support.google.com/mail/answer/15433283): "Next to the sender's name, click Unsubscribe." "To unsubscribe, some senders may require you to go to their website. Instead of an unsubscribe option, you get a "Go to website" option in the email." "After you unsubscribe, it may take a few days for you to stop receiving emails from the mailing list."
- Manage subscriptions (rolled out from 8 July 2025; https://support.google.com/mail/answer/15621070):
  - "When you unsubscribe from a sender in "Manage subscriptions," Gmail unsubscribes you from all active mailing lists related to the sender."
  - "When you unsubscribe from a sender, any new emails from them go to your spam folder."
  - "If you block a sender, it doesn't automatically unsubscribe you from their mailing list. Instead, any future emails from the sender go directly to Spam."
  - The website pop-up offers "Go to website" or "Block instead".
- Who makes the request (Google Workspace Updates, 8 July 2025, https://workspaceupdates.googleblog.com/2025/07/manage-email-subscriptions-in-gmail.html): "you can easily unsubscribe in one click, and Gmail will send an unsubscribe request to the sender on your behalf." Nearly the same words appear on the Keyword blog, 8 July 2025, https://blog.google/products/gmail/new-manage-subscriptions-unsubscribe/. The request comes from Google, not the user's device.
- After unsubscribing ("Report spam", https://support.google.com/mail/answer/1366858): "You tried to unsubscribe from this sender … If someone sends an email after you unsubscribe, their emails go directly to Spam."
- Checks: the button appears only after Google's "automated eligibility checks" (see 2.2). Gmail does not read body links. Mailto is still supported, but one-click is the requirement. Google documents no other checks.

### Apple Mail (macOS, iOS) and iCloud Mail
- Mail on Mac (Mail 16, macOS 15; https://support.apple.com/guide/mail/unsubscribe-from-mailing-lists-mlhld3405766/16.0/mac/15.0): "A banner below the message header indicates if the message is from a mailing list." "In the banner, click Unsubscribe, then click OK in the alert that appears." "The banner disappears from the email as Mail unsubscribes you from the mailing list." The macOS 27 guide no longer has this topic; the old URL now redirects to the guide's home page.
- iCloud Mail Cleanup on iCloud.com (https://support.apple.com/en-us/guide/icloud/mma3d15ee93e/icloud): "Use iCloud Mail Cleanup to unsubscribe from a sender in the Updates and Promotions categories, and automatically move future messages to the Trash." "You may also see unsubscribe recommendations after you've received enough messages in the Promotions and Updates categories." It also supports bulk unsubscribe from recommendations.
- Mechanism: **Apple does not document whether it sends mailto or one-click, or which checks it applies.** The only test we found is third-party and old: Al Iverson, Spam Resource, 7 February 2023 (https://www.spamresource.com/2023/02/faq-list-unsubscribe-on-apple-mail-on.html). It found iOS Mail used mailto only: "Apple's mail client seems to ignore the "http" versions …" and "they don't seem to have support for "list unsubscribe POST" currently." This is unverified for current versions.

### Outlook.com and Outlook on the web
- "How to manage email subscriptions in Outlook.com", https://support.microsoft.com/en-us/office/how-to-manage-email-subscriptions-in-outlook-com-26c8f447-2141-4bff-8781-80a4e6b7f0c8:
  - "Outlook.com examines incoming emails to determine if they are part of a subscription from the sender. After filtering out junk mail, it looks for subscription identifiers in the message header."
  - "You might not have the option to unsubscribe from certain emails if they have been filtered into junk mail, if you have added them to your list of blocked senders and domains, or if they are not from the same sender."
  - Blocking is a separate action, "Block <sender>".
- History, from Microsoft's Terry Zink in May 2017 (archived, https://learn.microsoft.com/en-us/archive/blogs/tzink/fixing-a-problem-with-unsubscribe-in-outlook-com):
  - "The widget above shows up when we think the message is bulk, and the message contains a List-Unsubscribe header, and that header contains a mailto. We parse out the mailto and send a message to the address … If the List-Unsubscribe header only has a http link, we do not show the widget."
  - The http link was refused because "Not all List-Unsubscribes are single click." A comment quotes the warning "we can't be sure that the unsubscribe function is safe … Block sender instead".
  - Malformed mailto fields once caused "weird bounces in their inbox".
  - The current mechanism, mailto or one-click, is not documented.

### Fastmail
"Unsubscribe", https://www.fastmail.help/hc/en-us/articles/6905792637967-Unsubscribe:
- "We offer the Unsubscribe option on legitimate mailing list emails that contain the X-ME-VSSU header. This is a Fastmail-specific header that we add to an incoming message if our spam filter detects that it contains unsubscribe details."
- "We will not offer the Unsubscribe option if our spam filter detects that the message is not part of a mailing list, or if it detects that the message is spam."
- "If the Unsubscribe option fails for any reason, we will offer the option to block the sender instead. … future messages from this address will be delivered straight to your Trash folder." Blocking "will block all future messages from that address, not just mailing list messages".
- "Delete all" is offered only with a List-ID header, and not if it "will cause non-mailing list emails from the same sender, such as billing notifications, to be deleted".
- Method and DKIM checks are not documented.

### Proton Mail (and SimpleLogin)
- Help page (https://proton.me/support/auto-unsubscribe): "When our systems detect that a message is from a mailing list, you'll be offered the option to unsubscribe from the list."
- Newsletters view (blog, 25 June 2025, https://proton.me/blog/proton-mail-newsletters): has "Two separate tabs … active subscriptions and those you've already unsubscribed from".
- What the open-source web client does (ProtonMail/WebClients at 745643b8, 2026-12-10):
  - The server works out `UnsubscribeMethods` as `{ OneClick, HttpClient, Mailto }`. The client never sees the raw headers.
  - **One-click is run by Proton's API, server side**: `oneClickUnsubscribe = (ID) => ({ method: 'post', url: 'mail/v4/messages/${ID}/unsubscribe' })`. The prompt says: "A request to unsubscribe from this mailing list will be sent to the sender of the newsletter and automatically processed." So the user's IP is never exposed. Bulk unsubscribe is allowed only for one-click: `return !!unsubscribeMethods.OneClick; // Only method supported by API`.
  - **https without one-click opens a browser tab after showing the URL**: "To unsubscribe from this mailing list, you will be taken to the following URL where instructions will be provided by the sender of the newsletter:"
  - **mailto sends an email from the user's address after showing its details**: "To unsubscribe from this mailing list, an email will be sent from ${boldFrom} with following details as defined by the sender of the newsletter:". It is plain text, with CC and BCC empty. The defaults are `Subject = 'Unsubscribe'` and `Body = 'Please, unsubscribe me'`. The client also sets `autoSaveContacts: AUTO_SAVE_CONTACTS.DISABLED // Unsubscribe request should not save "to" address in contact list`.
  - **Gate on the recipient**: the banner is hidden unless the message's original To is one of the user's own addresses: `if (!hasUnsubscribeMethods || !address || …) return null`.
  - **Gap to avoid for burner addresses**: mailto "will default to another address if this address cant send message". That would link a burner to another identity.
  - Order: the message banner tries OneClick, then HttpClient, then Mailto. The Newsletters view tries OneClick, then Mailto, then HttpClient.
  - Files: `applications/mail/src/app/components/message/extrasHeader/components/ExtraUnsubscribe.tsx`, `packages/shared/lib/api/messages.ts`, `packages/shared/lib/mail/messages.ts`, `applications/mail/src/app/components/view/NewsletterSubscription/helper.ts`.
- SimpleLogin (Proton's alias service, https://simplelogin.io/docs/getting-started/one-click-unsubscribe/): it adds its own one-click header to forwarded mail, which will "disable the alias" (or block the sender, as a setting) "by clicking on it". This shows one-click used as an alias kill switch.

### Summary

| Client | Shown when | Method | Documented checks | After unsubscribe |
|---|---|---|---|---|
| Gmail | Passes Google's eligibility checks | One-click, sent by Google; mailto supported; https-only goes to "Go to website" | Sender compliance; no body links | New mail goes to Spam |
| Apple Mail / iCloud | "message is from a mailing list"; iCloud recommends after "enough messages" | Undocumented (mailto only in a 2023 third-party test) | None documented | iCloud Cleanup moves to Trash |
| Outlook.com | Not junk; "subscription identifiers in the message header" | Undocumented today (2017: mailto only) | Junk filter; not offered for blocked senders | Separate Block |
| Fastmail | Spam filter adds X-ME-VSSU | Undocumented | Not spam, is a mailing list | Block (to Trash) if it fails |
| Proton | "systems detect … mailing list", To is the user's own address | One-click by the server; else tab; else mailto from the user | Recipient is the user | Newsletters "unsubscribed" tab |

None of these documents DKIM or DMARC alignment checks for unsubscribe. Gmail's "eligibility checks" include sender compliance, which includes DMARC for bulk senders.

---

## 4. Safety and privacy

### 4.1 When unsubscribing is risky
- **Spam that is not list mail.** The request confirms a live, read address. RFC 8058 §6: the operation "provides a strong hint to the mailer that the address to which the message was sent was valid". Every major client hides the button on junk mail.
- **Forged or added headers.** Unauthenticated List-* fields can point anywhere. A field added above a signed message is not covered by the signature (RFC 6376 §8.15).
- **Replayed signed mail.** The click unsubscribes someone else (RFC 6376 §8.6; RFC 8058 §6, "anyone with access to a message").
- **Tracking in links.** Englehardt, Han and Narayanan, "I never signed up for this! Privacy implications of email tracking", PoPETs 2018(1):109–126, https://petsymposium.org/popets/2018/popets-2018-0006.php: "About 30% of emails leak the recipient's email address to one or more of these third parties when they are viewed … further leaks occur if the recipient clicks links in emails." Body links and https landing pages fall in this group. The header POST carries only the sender's own token.
- **Malicious URLs.** Body links can lead to phishing or malware. For a server-side POST the risk is SSRF: the header URI can point at internal addresses (loopback, link-local, metadata services).
- **Redirect chains.** RFC 8058 forbids redirects. Following them can turn POST into GET (RFC 9110), go through tracking hops, or land on internal addresses.
- **mailto abuse.** A crafted mailto can send mail from the user to a third party (RFC 6068 §7: "identifies the sender to an unwanted third party", "financial charge"). It can also carry cc and bcc, or a subscribe command for another list.
- **Network identity.** A POST from the device reveals the user's IP, timing and client fingerprint. A mailto from an alias could reveal links between the user's addresses.

### 4.2 When it is safe
- The user received the list before, the message passed spam filtering, and the list headers are signed by the From domain (DMARC-aligned DKIM covering them).
- The request is the sender's own one-click POST, carrying only the sender's token, made without cookies from a non-user IP.
- A law-abiding sender learns nothing new: it already knows the address, and CAN-SPAM bars it from selling or transferring the address after an opt-out (15 U.S.C. 7704(a)(4)(A)(iv)).

### 4.3 Rules for automatic unsubscribe (recommendation, with sources)

**Gates, all required before any contact with the sender**
- G1 Consent. The user chose "unsubscribe and block" for this sender. The confirmation says a request will be sent, and for mailto, from which address to which address (RFC 8058 §3.2; RFC 2369 §5; RFC 6068 §7).
- G2 Not spam. The message passed our spam and phishing filters. Never act on mail in Spam, mail flagged as phishing, or mail that failed DMARC (Gmail, Outlook.com and Fastmail practice).
- G3 Known list. The same List-Id or From has sent several messages over days, or the user engaged with it before (compare Yahoo's "sufficient reputation and engagement" and iCloud's "enough messages"). The thresholds are ours to tune.
- G4 Addressed to the user. The envelope recipient is the user's address or alias, and for one-click that address is in To or Cc. Proton gates its banner this way. This defeats DKIM replay. Discussion lists have the list's address in To, so for them rely on G3.
- G5 One of each. Exactly one List-Unsubscribe field, and for one-click exactly one List-Unsubscribe-Post field (RFC 2369 §3; RFC 6376 §8.15). Parse per RFC 2369 §2.
- G6 Signed and aligned.
  - Take the DKIM verdict our own MTA recorded at delivery (RFC 8601 §5). Find the passing signature through `header.b` (RFC 6008).
  - Its h= must name List-Unsubscribe, and also List-Unsubscribe-Post for one-click (RFC 8058 §4).
  - Its d= must share the Organizational Domain of the From domain (RFC 9989 relaxed alignment), or of the List-Id domain for discussion lists.
  - Prefer signatures that list the field names one extra time (oversigning).

**One-click (preferred)**
- O1 List-Unsubscribe-Post equals `List-Unsubscribe=One-Click`, compared case-insensitively. Any other value is not an unsubscribe. Note the proposed `Wrong-Recipient=One-Click`.
- O2 Target the first `https:` URI in the field.
  - Reject `http:`, userinfo, IP-literal hosts, non-default ports, and oversized URIs (our hardening).
  - Reject hosts that resolve to non-public addresses. OWASP: "verify that it is a public address, rejecting loopback, link-local, private, multicast, and other special-purpose addresses". Then "Bind the connection to a validated address …; checking DNS answers separately does not prevent DNS rebinding."
- O3 Request: `POST`, `Content-Type: application/x-www-form-urlencoded`, body `List-Unsubscribe=One-Click` (26 bytes).
  - Send no Cookie, no Authorization, no Referer or Origin, and a generic User-Agent. Use a fresh connection with no shared state (RFC 8058 §3.1, §6).
  - Validate the TLS certificate.
- O4 Redirects are failures and are never followed (RFC 8058 §3.1; RFC 9110 §15.4.3; OWASP: "disable the support for redirection in the web client used").
- O5 Network origin: the server's egress or a privacy-network exit, never the device. DNS is resolved at the egress. Gmail and Proton both make the request server side.
  - (R) Add a random delay of minutes, so the request time does not reveal when the user was active.
  - (R) Note that some unsubscribe endpoints sit behind bot protection that may refuse VPN or exit IPs. Treat a 403 or a challenge page as "try another exit once, later".
- O6 Use the newest message for each list, because the mechanism only has to work for 30 days (CAN-SPAM) or 60 days (CASL) after sending. Send one POST per distinct list from the sender: one-click removes only that list (Gmail FAQ), while Gmail's "Manage subscriptions" removes "all active mailing lists related to the sender".

**mailto (fallback)**
- M1 Only when G1 to G6 hold, with the aligned signature covering List-Unsubscribe.
- M2 Take the single recipient from the URI, and only the subject and body hfields. Ignore cc, bcc and every other hfield (RFC 6068 §3, §4). Cap the lengths, send plain text, add no signature, no quoted original, no attachments and no read receipt. Default the subject to "unsubscribe".
- M3 Never send to the message's From, Reply-To or Sender (RFC 3834 §4). Only the sender-designated mailto counts as the sender's mechanism under CAN-SPAM.
- M4 Send from the exact address that received the message, which is the burner or alias. CAN-SPAM's opt-out is "at the electronic mail address where the message was received". Never fall back to another of the user's addresses, which is Proton's gap. If that address cannot send, use block only.
- M5 Don't add the recipient to contacts (Proton does the same). Send replies and bounces to the unsubscribe log, not the inbox (Outlook.com's 2017 "weird bounces"). (R) Make sure the outbound mail carries no Received header with the device's IP.

**Never**
- GET an https URI that has no List-Unsubscribe-Post. It usually leads to a confirmation page (RFC 8058 §1), and Gmail, Proton and Outlook.com (2017) all hand such links to the user instead.
- Follow body links, or parse the body for unsubscribe links. Gmail: "No."
- Use `file:` or any scheme other than https and mailto (RFC 2369 §5).

### 4.4 Timeouts, retries, outcomes (recommendation; no standard or provider documents these)
- Timeouts: about 10 s to connect and complete TLS, about 30 s in total. Read at most about 64 KB of the response, never render it, never run scripts and never load sub-resources.
- Outcomes:
  - 2xx is success; 202 and 204 count.
  - 3xx is a non-compliant failure; don't follow it.
  - 400, 401, 404, 405, 410 and 422 are permanent failures.
  - 403 is a permanent failure after one retry from another exit.
  - TLS or certificate errors are permanent failures; never bypass them.
  - DNS failure, connection errors, timeouts, 408, 425, 429 and 5xx are transient.
- Retries: exponential backoff with jitter, for example 1 min, 10 min, 1 h, 6 h and 24 h, at most 5 tries in about 48 h. Honor `Retry-After` up to a cap. CAN-SPAM itself allows a mechanism to be "unexpectedly and temporarily unable to receive messages or process requests due to a technical problem … if the problem is corrected within a reasonable time period" (7704(a)(3)(C)).
- When retries run out, or on a permanent failure: send the mailto if it passes M1 to M5, else block only. RFC 2369: "using another only if the first one used failed."
- Each list gets at most one successful request. Do not repeat it on later mail, which the block refuses anyway.

### 4.5 What to record (recommendation)
For each sender and list:
- **Consent:** time, the sender or list chosen, and the confirmation text version.
- **Message used:** internal ID and Message-ID, received time, From, List-Id, and the recipient address it reached.
- **Checks:**
  - spam verdict and DMARC result;
  - DKIM d=, s= and header.b, and whether h= covered both fields and how often;
  - alignment result and field counts;
  - the evidence for a known list;
  - a reason code for each failed gate.
- **Method:** one-click, mailto or none (block only).
- **Target:** URI host in the clear. Store the full URI encrypted to the user or as a keyed hash, because it holds the recipient token and sometimes the plaintext address (RFC 8058 §6). For mailto, the address.
- **Egress:** server or privacy-network exit (region or ASN), never the device IP.
- **Each attempt:** time, status code or error class, latency, bytes read. For mailto, the queue ID and any delivery status notification.
- **Expected stop:** success + 48 h (Gmail and Yahoo rules); US legal limit + 10 business days (CAN-SPAM); Canada + 10 business days (CASL); EU "without undue delay" (GDPR Art. 21(3) stops the processing; Art. 12(3) allows one month to inform).
- **After:** list mail that arrives (or is refused) after the expected stop, with count, dates and Message-IDs. This is evidence for a complaint (FTC ReportFraud, a data protection authority) and a signal for the spam detector.
- **Retention:** keep the record while the block rule exists, and delete it with the rule.

### 4.6 Senders that fail the rules
| Case | Action |
|---|---|
| No List-Unsubscribe; DKIM missing, failing, not covering or unaligned; duplicate fields; in Spam or phishing | Block only. Refuse future mail at SMTP time, make no contact with the sender, and feed the spam detector as spam. RFC 8058 §4: "SHOULD NOT offer a one-click unsubscribe" |
| https URI only, without List-Unsubscribe-Post | Block. (R) At most offer a "visit the unsubscribe page" link that the user opens by hand in a cookie-less, isolated view through the privacy network. This is what Gmail's "Go to website" and Proton's tab do |
| mailto only, but signature unaligned or list unknown | Block only |
| One-click fails permanently or retries run out | mailto if eligible, else block only, and log it |
| Mail still arrives after the expected stop | It is already refused. Mark the sender "ignored unsubscribe", keep the evidence, and feed the spam detector |

How to refuse: during the SMTP transaction (5xx at RCPT or end-of-DATA), never accept-then-bounce. RFC 5321 §6.2 says bounces are for mail that "cannot be rejected by the SMTP server during the SMTP transaction". A bounce after acceptance goes to a possibly forged envelope sender. The sibling notes `blocking.md` cover the refusal in depth: they recommend `550 5.7.1` and argue against a false 5.1.1. Two points from those notes matter here:
- Refusals also unsubscribe passively. Gmail tells senders to "Automatically unsubscribe recipients who have multiple bounced messages". RFC 9989 §7.4, quoted in blocking.md, notes that list software cancels subscriptions after rejections. So even when no unsubscribe request could be sent, refusing the mail ends most legitimate list mail over time.
- Blocking by From address also blocks that address's receipts and notices (Fastmail warns of this). (R) Block by List-Id where there is one, and say so in the UI.

---

## 5. Legal context (brief)

**US, CAN-SPAM** (15 U.S.C. 7704, https://www.law.cornell.edu/uscode/text/15/7704)
- Mechanism: the message must contain "a functioning return electronic mail address or other Internet-based mechanism, clearly and conspicuously displayed". Through it the recipient may request "not to receive future commercial electronic mail messages from that sender at the electronic mail address where the message was received". The mechanism "remains capable of receiving such messages or communications for no less than 30 days after the transmission of the original message" (§7704(a)(3)(A)).
- After a request, sending is unlawful "more than 10 business days after the receipt of such request" (§7704(a)(4)(A)(i)). Selling, leasing or transferring the address is also barred (§7704(a)(4)(A)(iv)).
- 16 CFR 316.5 (https://www.ecfr.gov/current/title-16/part-316/section-316.5): no fee, no "information other than the recipient's electronic mail address and opt-out preferences", and no steps "except sending a reply electronic mail message or visiting a single Internet Web page".
- FTC compliance guide (August 2023, edited January 2024; https://www.ftc.gov/business-guidance/resources/can-spam-act-compliance-guide-business): "Any opt-out mechanism you offer must be able to process opt-out requests for at least 30 days after you send your message." "You must honor a recipient's opt-out request within 10 business days."

**EU, GDPR** (Regulation (EU) 2016/679; official text https://eur-lex.europa.eu/eli/reg/2016/679/oj, quoted via https://gdpr-info.eu because EUR-Lex refused automated fetches)
- Art. 7(3): "The data subject shall have the right to withdraw his or her consent at any time." … "It shall be as easy to withdraw as to give consent."
- Art. 21(2): "Where personal data are processed for direct marketing purposes, the data subject shall have the right to object at any time to processing of personal data concerning him or her for such marketing". Art. 21(3): "Where the data subject objects to processing for direct marketing purposes, the personal data shall no longer be processed for such purposes."
- Art. 12(3): information on action taken goes to the data subject "without undue delay and in any event within one month of receipt of the request."

**EU, ePrivacy Directive 2002/58/EC as amended by 2009/136/EC** (https://eur-lex.europa.eu/eli/dir/2002/58/oj; quoted via https://www.legislation.gov.uk/eudr/2002/58/article/13)
- Art. 13(2), the soft opt-in, requires that customers "are given the opportunity to object, free of charge and in an easy manner, … on the occasion of each message".
- Art. 13(4) prohibits marketing mail that does "not have a valid address to which the recipient may send a request that such communications cease".
- The proposed ePrivacy Regulation was withdrawn. Per the European Parliament's Legislative Train, the Commission approved the withdrawal on 16 July 2025, and it was published in the Official Journal on 6 October 2025 (https://www.europarl.europa.eu/legislative-train/spotlight-JD22/file-jd-e-privacy-reform). The Directive and national laws still apply.

**Canada, CASL s. 11** (https://laws-lois.justice.gc.ca/eng/acts/E-1.6/page-2.html): the address or page must be "valid for a minimum of 60 days". The sender must give effect to an unsubscribe "without delay, and in any event no later than 10 business days after the indication has been sent, without any further action being required on the part of the person who so indicated."

**What this means for a client acting for the user**
- The duties fall on the sender. The client is the recipient's own tool, not a sender of commercial mail, so it takes on no CAN-SPAM duties. In the EU, objecting to direct marketing is the user's absolute right, it needs no particular form, and the user may exercise it through their software.
- Use the sender's own mechanism, the header URI or the header mailto. That makes the request attributable and plainly "a request using a mechanism provided" by the sender, which starts its clock. One-click also matches CASL's "without any further action" and 316.5's "single … page" limits.
- We found no FTC text specific to header-based mechanisms. The cleanest case is the sender's own URI or address, sent from the address where the mail was received.
- Act on recent mail, within 30 days (US) or 60 days (Canada). Older mechanisms may lawfully be dead.
- Keep the log as evidence (4.5). If mail continues after the deadlines, the user can complain to the FTC or a data protection authority.
- Blocking is the user's right whatever the sender does. It does not depend on the unsubscribe succeeding.

---

## 6. Gaps and open points
- **One-click share in real mail is unmeasured** (2.3). Measure our own inbound mail: both fields present, a covering signature, an aligned covering signature. Then decide whether G6 should also accept a covering signature that is not aligned when DMARC passes through SPF. Gmail allows SPF-only alignment.
- **Apple, Outlook.com and Fastmail do not document** whether they use mailto or one-click, or whether they check DKIM. Only Proton's behaviour is confirmed, from its source code.
- **Auto-Submitted labelling of the mailto unsubscribe** is a grey area under RFC 3834 §5.2. Test it against the main list managers before choosing.
- **Bot protection** on unsubscribe endpoints may refuse privacy-network exits. Measure the failure rate by exit type.
- **Vendor numbers** (InboxEagle, unspam.email) and the 2023 Apple test are not primary sources. Treat them as indications only.
- **Research-paper rule:** if a design cites the PoPETs 2018 paper (section 4.1), it needs an entry in factury/research/papers/ (owner rule of 2026-12-04). That entry has not been added.

---

## 7. Sources

Standards and drafts
1. RFC 2369, The Use of URLs as Meta-Syntax for Core Mail List Commands and their Transport through Message Header Fields, July 1998. https://www.rfc-editor.org/rfc/rfc2369
2. RFC 8058, Signaling One-Click Functionality for List Email Headers, January 2017. https://www.rfc-editor.org/rfc/rfc8058. Errata: https://errata.rfc-editor.org/rfc8058 (EID 5559 verified 2018-11-26; EIDs 5117 and 8927 verified 2026-05-28)
3. RFC 6068, The 'mailto' URI Scheme, October 2010. https://www.rfc-editor.org/rfc/rfc6068
4. RFC 6376, DomainKeys Identified Mail (DKIM) Signatures, September 2011. https://www.rfc-editor.org/rfc/rfc6376
5. RFC 9989, Domain-Based Message Authentication, Reporting, and Conformance (DMARC), May 2026 (obsoletes RFC 7489 and 9091). https://www.rfc-editor.org/rfc/rfc9989
6. RFC 8601, Message Header Field for Indicating Message Authentication Status, May 2019. https://www.rfc-editor.org/rfc/rfc8601
7. RFC 6008, Authentication-Results Registration for Differentiating among Cryptographic Results, September 2010. https://www.rfc-editor.org/rfc/rfc6008
8. RFC 9110, HTTP Semantics, June 2022. https://www.rfc-editor.org/rfc/rfc9110
9. RFC 3834, Recommendations for Automatic Responses to Electronic Mail, August 2004. https://www.rfc-editor.org/rfc/rfc3834
10. RFC 5321, Simple Mail Transfer Protocol, October 2008. https://www.rfc-editor.org/rfc/rfc5321
11. draft-ietf-mailmaint-wrong-recipient-05, 30 November 2025 (expired 3 June 2026). https://datatracker.ietf.org/doc/draft-ietf-mailmaint-wrong-recipient/

Mailbox provider sender rules
12. Google, Email sender guidelines. https://support.google.com/a/answer/81126
13. Google, Email sender guidelines FAQ. https://support.google.com/a/answer/14229414
14. Yahoo, Sender Requirements & Recommendations. https://senders.yahooinc.com/best-practices/
15. Yahoo, FAQs. https://senders.yahooinc.com/faqs/
16. Yahoo, Subscription Hub. https://senders.yahooinc.com/subhub/
17. Microsoft, Strengthening Email Ecosystem: Outlook's New Requirements for High‐Volume Senders, 2 April 2025 (updated 29 and 30 April 2025). https://techcommunity.microsoft.com/blog/microsoftdefenderforoffice365blog/strengthening-email-ecosystem-outlook%E2%80%99s-new-requirements-for-high%E2%80%90volume-senders/4399730
18. Apple, Postmaster information for iCloud Mail, 25 February 2025. https://support.apple.com/en-us/102322
19. 1&1 Mail & Media (GMX, WEB.DE), Requirements and Recommendations. https://postmaster.gmx.com/en/requirements-and-recommendations

Client documentation and code
20. Gmail Help, Manage your subscriptions in Gmail. https://support.google.com/mail/answer/15621070
21. Gmail Help, Unsubscribe from an email. https://support.google.com/mail/answer/15433283
22. Gmail Help, Block an email address in Gmail. https://support.google.com/mail/answer/8151
23. Gmail Help, Report spam in Gmail. https://support.google.com/mail/answer/1366858
24. Google Workspace Updates, Manage email subscriptions in Gmail, 8 July 2025. https://workspaceupdates.googleblog.com/2025/07/manage-email-subscriptions-in-gmail.html
25. Google, The Keyword, Declutter your inbox with Gmail's newest feature, 8 July 2025. https://blog.google/products/gmail/new-manage-subscriptions-unsubscribe/
26. Apple, Unsubscribe from mailing lists in Mail on Mac (Mail 16, macOS 15). https://support.apple.com/guide/mail/unsubscribe-from-mailing-lists-mlhld3405766/16.0/mac/15.0
27. Apple, Automatically clean up your iCloud Mail inbox on iCloud.com. https://support.apple.com/en-us/guide/icloud/mma3d15ee93e/icloud
28. Microsoft Support, How to manage email subscriptions in Outlook.com. https://support.microsoft.com/en-us/office/how-to-manage-email-subscriptions-in-outlook-com-26c8f447-2141-4bff-8781-80a4e6b7f0c8
29. Terry Zink (Microsoft), Fixing a problem with "Unsubscribe" in Outlook.com, May 2017 (archived). https://learn.microsoft.com/en-us/archive/blogs/tzink/fixing-a-problem-with-unsubscribe-in-outlook-com
30. Fastmail, Unsubscribe. https://www.fastmail.help/hc/en-us/articles/6905792637967-Unsubscribe
31. Proton, How to unsubscribe from newsletters. https://proton.me/support/auto-unsubscribe
32. Proton, Manage Proton Mail subscriptions with the Newsletters view, 25 June 2025. https://proton.me/blog/proton-mail-newsletters
33. ProtonMail/WebClients at 745643b8 (2026-12-10). https://github.com/ProtonMail/WebClients/blob/745643b8455c220b65c89860645c433435bf3357/applications/mail/src/app/components/message/extrasHeader/components/ExtraUnsubscribe.tsx and https://github.com/ProtonMail/WebClients/blob/745643b8455c220b65c89860645c433435bf3357/packages/shared/lib/api/messages.ts
34. SimpleLogin docs, One-click unsubscribe. https://simplelogin.io/docs/getting-started/one-click-unsubscribe/
35. Al Iverson, Spam Resource, FAQ: List-Unsubscribe on Apple Mail on iOS, 7 February 2023 (third-party). https://www.spamresource.com/2023/02/faq-list-unsubscribe-on-apple-mail-on.html

Law
36. 15 U.S.C. 7704 (CAN-SPAM). https://www.law.cornell.edu/uscode/text/15/7704
37. 16 CFR 316.5. https://www.ecfr.gov/current/title-16/part-316/section-316.5
38. FTC, CAN-SPAM Act: A Compliance Guide for Business (August 2023, edited January 2024). https://www.ftc.gov/business-guidance/resources/can-spam-act-compliance-guide-business
39. GDPR Arts. 7, 12, 21. https://eur-lex.europa.eu/eli/reg/2016/679/oj (quoted via https://gdpr-info.eu/art-7-gdpr/, /art-12-gdpr/, /art-21-gdpr/)
40. ePrivacy Directive 2002/58/EC, Art. 13. https://eur-lex.europa.eu/eli/dir/2002/58/oj (quoted via https://www.legislation.gov.uk/eudr/2002/58/article/13)
41. European Parliament, Legislative Train: ePrivacy reform (withdrawal). https://www.europarl.europa.eu/legislative-train/spotlight-JD22/file-jd-e-privacy-reform
42. Canada, Canada's Anti-Spam Legislation (S.C. 2010, c. 23), s. 11. https://laws-lois.justice.gc.ca/eng/acts/E-1.6/page-2.html

Security, privacy and measurement
43. OWASP, Server-Side Request Forgery Prevention Cheat Sheet. https://cheatsheetseries.owasp.org/cheatsheets/Server_Side_Request_Forgery_Prevention_Cheat_Sheet.html
44. S. Englehardt, J. Han, A. Narayanan, I never signed up for this! Privacy implications of email tracking, PoPETs 2018(1):109–126. https://petsymposium.org/popets/2018/popets-2018-0006.php
45. InboxEagle, List-Unsubscribe Header: Does It Actually Reduce Spam Rates?, 22 April 2026, updated 3 December 2026 (vendor). https://www.inboxeagle.com/blog/list-unsubscribe-headers-spam-rates/
46. unspam.email, List-Unsubscribe Header: What is it and Why it's Important, updated 30 October 2026 (vendor). https://unspam.email/articles/list-unsubscribe-header
