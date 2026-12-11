# Blocked senders can be refused before delivery, with no URnetwork server learning who they are

The owner asked for a cleanup flow in Burner, "a progress carousel of emails it thinks are spam or email lists", that "asks the user to approve or unsubscribe and block each sender", with "the decisions get recorded in the spam detector", unsubscribes sent "as an automatic reply in the background", and "bounce (never receive) any sender that is on the block list. we will treat blocked email as undelivered and bounced", called "Block Wizard" (CO-110, 2026-12-10). Read on 2026-12-10, the standards and the mailbox providers' practice support every part of it for list mail and spam: **refuse the blocked sender inside the SMTP session, on the person's own receiver, so the sending server bounces the mail and nothing is ever received; unsubscribe only where the list proves its unsubscribe header with a signature; and teach the spam detector each decision, on the person's devices alone.** For a person, as opposed to a list, every large provider keeps a block quiet instead of bouncing it; asked, the owner kept the bounce for every block, a person's included (CO-111). DESIGN-SECOND-PASS.md's entry 19 designs the flow.

Three notes hold the evidence, each quote checked against a local copy of its source: [refusing mail from blocked senders](../../research_notes/Block%20Wizard/blocking.md), [unsubscribing in the background](../../research_notes/Block%20Wizard/unsubscribe.md), and [cleanup flows and learning from decisions](../../research_notes/Block%20Wizard/cleanup-ux.md).

## Refuse in the session; never accept and then bounce

SMTP lets a server refuse for its own reasons: "It is a well-established principle that an SMTP server may refuse to accept mail for any operational or technical reason that makes sense to the site providing the server", and "a 550 code SHOULD be used in response to EHLO (or HELO), MAIL, or RCPT as appropriate" (RFC 5321 §7.9). A refusal before acceptance costs the receiver nothing: the sending server keeps the message and tells its own sender. Once a server has accepted a message, the bounce is its own to write: "If there is a delivery failure after acceptance of a message, the receiver-SMTP MUST formulate and mail a notification message" (§6.1). Sent to a forged sender, that notice is backscatter, which SPF warns against (RFC 7208 §2.5), and Sieve's reject agrees: "rejecting messages before delivery is better than accepting and bouncing them" (RFC 5429 §4). So the owner's "never receive" has one honest form: a refusal before the `250`.

In Burner's design the session that can refuse is already on the person's side. TLS ends at the receiver, the person's own device or indexer, a Team's mail indexers, or the network's indexer enclave; the mail edge sees only the server name and the connecting address. A refusal there needs no URnetwork server to see a sender.

## What to refuse on, and when

- **At RCPT,** the envelope sender: its address, and its domain with each parent domain, for a block that names an organization's domain. The refusal goes to that recipient alone.
- **At the message's end,** the header From and the List-Id, which arrive only with the message. SMTP gives one reply to a message's end for all its recipients (RFC 2033 §3), and refusing only some means accepting and bouncing for the rest (RFC 5429 §2.1.2). So while any mailbox holds blocks, a transaction carries one mailbox's recipients, and the others get `452 4.5.3`, which "should normally result in the segmentation of the message into two, the remainder of the recipients to be delivered on a subsequent delivery attempt" (RFC 3463 §3.6). One person's block never refuses another's mail.
- **The reply** is `550 5.7.1 Delivery not authorized, message refused`, RFC 3463's own words, the same for every block, since "revealing the reason for the rejection might give an attacker enough information to bypass those efforts on a later attempt" (RFC 9989 §7.2).
- **The keys:** a List-Id, an exact address, or for spam a domain with its subdomains. Never a public mailbox domain, a display name, which DMARC doesn't cover (RFC 9989 §11.4), or a DKIM domain that doesn't align with From, since "a message can bear a valid signature from any domain, even one used by a bad actor" (RFC 9989 §4.4.1).

## Refusing has a cost the person should know

A list's bounces go "to a list administrator, not to the message originator" (RFC 5321 §3.9.2), and lists drop addresses that bounce: "it looks to the list manager as though the recipient's email address is no longer working, so the address is automatically unsubscribed" (RFC 9989 §7.4). M3AAWG's sender practices make it a rule: remove an address that "bounces consecutively at least two times over two weeks or more" (Sender Best Common Practices 4.0, §2.2). That is the point of a bounce for a list, and it means a list the person unblocks may need a new subscription. Block Wizard says so at Unblock.

## Where the block list lives

The readable list, every decision and its history stay in the person's mailbox, end-to-end encrypted, read only by their own devices. The receivers need only to match, so they get keyed tags: HMACs of each block's kind and value under a key that never leaves the person's devices and the receivers, sorted, padded with random tags to a power of two, and sealed to the receivers alone. Other members of a Team, its audit reader and every URnetwork server see none of it. What still leaks is small and stated: a sender learns from the bounce that its mail was refused, and from a `452 4.5.3` that some mailbox among its recipients holds blocks; a receiver holding the tags can test a sender it guesses; an exit sees the host of a one-click request, never whose; and URnetwork's servers see the padded sizes and change times of the block files, which show roughly how many blocks a mailbox holds and when they change.

## Unsubscribing in the background

RFC 8058's one-click request is the only unsubscribe safe to send without the person on the page, and only under its rules: "The mail receiver MUST NOT perform a POST on the HTTPS URI without user consent" (§3.2); "The POST request MUST NOT include cookies, HTTP authorization, or any other context information" (§3.1); "The mail sender MUST NOT return an HTTPS redirect" (§3.1); and the headers "MUST be covered by the signature" of a valid DKIM signature (§4). RFC 2369's `mailto:` form is the "automatic reply" the owner asked for; it goes to the list's address alone, never to From or Reply-To (RFC 3834 §4), with only a subject and body, the fields "believed to be both safe and useful in the general case" (RFC 6068 §4).

Spam must never be unsubscribed: an unsubscribe "provides a strong hint to the mailer that the address to which the message was sent was valid" (RFC 8058 §6), and spam fakes the header cheaply. In one study of a challenge-response service's mail, 0.6% of spam carried it against 43% of legitimate mail, and "spoofing the Unsubscribe header is extremely easy" (Isacenkova and Balzarotti, ASIA CCS 2014). So Block Wizard unsubscribes only from list mail that has mailed the person before, isn't spam, passes DMARC and signs its one unsubscribe header with its own domain; the one-click request leaves through a URnetwork exit, so the list never sees the person's address. Everything else gets Block alone, and each card says which it will do.

## What the spam detector learns

Gmail's Priority Inbox puts a per-person model on top of a global one and weights "a manual correction by a user" more; personal models cut its error on mail people marked from 45% to 38%, and personal thresholds to 31% (Aberdeen, Pacovsky and Slater, 2010). A filter's own guesses are not labels: trained on them "as if it were the gold standard", a filter missed 8.11% of spam against 1.51% with true feedback, and "Ham and spam misclassification proportions should be reported separately" (Cormack and Lynam, ACM TOIS 2007). People want to steer: they "preferred the teacher-triggered queries" (Amershi, Cakmak, Knox and Kulesza, AI Magazine 2014), and correcting a text classifier, their most frequent barrier was "selecting the right words or messages to modify to fix the assistant", 40% of all barriers (Kulesza and others, ACM TiiS 2011). So each decision becomes a labelled example per sender, on the person's own devices; the detector never trains on its own guesses, nothing is learned across people, and wrong blocks and misses are counted apart.

## What providers do with a person's block

No large provider bounces a person's own block. Gmail: "After you block the sender, all future emails from them go to Spam." Outlook moves the mail to Junk, Apple Mail and Fastmail to Trash; Fastmail removed its bounce action in 2009 and made "All reject rules now silent discards" in 2012, because of backscatter. Proton: "senders are never notified that they are blocked", and to people blocking a stalker, "When you block a sender, they won't be informed that they've been blocked." Tuta discards silently and Yahoo blocks "anonymously". Only an administrator's block in Google Workspace rejects with a notice. A bounce tells a harasser their mail didn't arrive, which may tell them they're blocked.

Asked with this in view, the owner chose "Bounce everyone" (CO-111): a person's block is refused as a list's is, with the same neutral text. So the sheet that blocks someone from one of their messages says it first: "Their mail will be refused, and they'll be told it wasn't delivered."

## What entry 19 takes

- Block Wizard: started by the person, a dozen senders a batch, biggest first; Keep, Unsubscribe and block, Block, Later; nothing done before Done; a history and Unblock. Mail the person needs, contacts, replies, codes, receipts and bills, never shows.
- Refusal at the receiver, inside the session, at RCPT and at the message's end, with one mailbox per transaction while any holds blocks.
- The readable list on the person's devices; keyed, padded tags at the receivers.
- Unsubscribes only through the gates above: one-click through an exit, or the plain automatic reply from the exact address the list mails.
- The spam detector's per-sender layer, on the person's devices.
- Every block bounces, a person's included, as the owner chose: "Bounce everyone" (CO-111).

## Open points

- Peer review may reopen the other seventeen questions, each answered in the entry.
- Quotes from product pages without a local copy, in the notes' sections on other apps, were not checked again; the design rests on none of them.
