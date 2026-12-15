# Inbox cleanup flows and learning from user decisions: research notes

Written 2026-12-10, for Burner's cleanup flow (entry 19, "Block Wizard"): a progress carousel of suspected spam and list mail, one sender at a time, Keep or Unsubscribe and block. The decisions feed the spam detector, which runs on the user's devices because the server cannot read mail.

Method: official help pages, standards (RFCs), papers and regulator records, quoted with URLs and dates. Help pages were read on 2026-12-10. Some pages sit behind bot walls (Mozilla support, ACM, the City University repository). Their quotes come from the search engine's excerpt of the page and are marked "(search excerpt)". Downloaded PDFs were read locally as text; the copies were kept with the research, outside the repository. Numbers in brackets point to the source list in section 6.

**Checked again for entry 19 (2026-12-10).** The quotes and numbers that entry 19 uses, from the papers of Aberdeen, Pacovsky and Slater [8], Isacenkova and Balzarotti [30], Amershi, Cakmak, Knox and Kulesza [44], Kulesza and others [63], Cormack and Lynam [69] and Sculley and others [70], were checked against the PDFs, and the RFCs' against their texts. The product pages, articles and other papers quoted here have no local copy and were not checked again; entry 19 rests on none of them.

---

## 0. Recommendations in brief

- **Flow.** The user starts each session; the app never interrupts with a queue of questions. Each session is a small batch (about 10 to 15 senders) with the biggest wins first. There is one card per sender or list, with facts, a reason and the verification state. The buttons are Keep, Unsubscribe and block (list mail) or Block (spam), and Later. Swipe is a shortcut, never the only way. Every decision gets an undo toast and goes into a history list. The session ends with a summary and can be resumed.
- **Signals.** An explainable, rules-first scheme. The edge checks SPF, DKIM and DMARC and stamps Authentication-Results (RFC 8601), which the device trusts. The device then applies, in order: the user's own decisions; protected classes, which never appear on a card; the kind of mail, from list headers; engagement history (read rate, replies, contacts, volume); and last a small per-user content model that only ranks and labels the uncertain band. Every card shows the top two facts in plain words.
- **Learning.** Each decision is stored as a labelled record per sender key (List-Id or List-Unsubscribe target, From address, DKIM signing domain) plus a few message examples. The model is a shipped base model plus a per-user additive model trained on the device, synced end-to-end encrypted between the user's own devices, with no cross-user learning. Nothing leaves the device except what delivery needs: the block list, which the server must hold to refuse mail during the SMTP session, and the unsubscribe request itself.
- **Safeguards.**
  - Protected mail never reaches a card: contacts, people the user has written to, codes, security alerts, receipts, orders and bills.
  - Blocks are keyed narrowly (list or address, never the organisation's whole domain).
  - "Keep" puts a sender on the always-deliver list only when the sender is authenticated.
  - Spam is blocked, never unsubscribed.
  - One-click unsubscribe (RFC 8058) runs only when DKIM covers both List-Unsubscribe headers.
  - Blocked mail is refused during the SMTP session, never accepted and then bounced (no backscatter).
  - The user is warned that refused mail makes a sender's ESP suppress the address, so an unblock may need a resubscribe.

---

## 1. Existing cleanup flows

### 1.1 Gmail

- **Manage subscriptions** was announced on 8 July 2025 by Chris Doan, Director of Gmail [1]. It shows "your active subscriptions sorted by the most frequent senders", each with "the number of emails they've sent you in the past few weeks". "Easily unsubscribe in one click, and Gmail will send an unsubscribe request to the sender on your behalf." It rolled out "on web, Android and iOS to select countries" (the Workspace post gives the dates [2]).
- **After an unsubscribe**, the Help Center says [3]:
  - "Gmail unsubscribes you from all active mailing lists related to the sender."
  - "It can take a few days for the sender to unsubscribe you."
  - Meanwhile "any new emails from them go to your spam folder", and "A banner on these emails explains why the emails are in spam."
  - Blocking is separate: "If you block a sender, it doesn't automatically unsubscribe you from their mailing list. Instead, any future emails from the sender go directly to Spam."
  - When a sender only offers a web page, the pop-up offers "Go to website" or "Block instead".
  - No undo for an unsubscribe is documented.
- **Unsubscribing from a single message** "might only unsubscribe you from a single mailing list from the sender", and "it may take a few days for you to stop receiving emails from the mailing list" [4].
- **Unsubscribe suggestions** were announced on 25 April 2018 by David Thacker, VP of G Suite [5]: "Using intelligence, unsubscribe suggestions appear based on cues like how many emails you get from a sender", along with how many of them you open. The often-repeated "not opened in 30 days" rule comes only from third-party marketing sites; I found no Google source for it.
- **Spam reporting and reasons** [6]:
  - "As you report more spam, Gmail identifies similar emails as spam more efficiently."
  - When you report spam, "Google receives a copy of the email." Gmail's shared learning sees content, which an E2EE app cannot do.
  - The reason banners include "Messages from an unconfirmed sender", "You tried to unsubscribe from this sender", "Emails you sent to Spam" and "Spoofed email addresses". This is a ready model for plain-language reasons.
- **Personalisation.** The Gmail TensorFlow post (6 February 2019, Neil Kumaran) says ML "helps us personalize our spam protections to each user", because "what one person considers spam another person might consider an important message", for example newsletters and app notifications [7].
- **Priority Inbox** (Aberdeen, Pacovsky and Slater, Google, 2010) [8]:
  - It combines a global model and a per-user model in log-odds. "Because “importance” is highly personal, we try to predict it by learning a per-user statistical model."
  - Its features include social ones: "the percentage of a sender’s mail that is read by the recipient".
  - "a manual correction by a user is given a higher value of C", meaning explicit decisions get more weight.
  - Error on 160k user-marked messages: **global model 45%, per-user models 38%, per-user models with per-user thresholds 31%**.
  - "unlike spam classification, users do not agree on the cost of a false positive versus a false negative."
  - Outcome metric: "Priority Inbox users (approx. 2000 users) spent 6% less time reading mail overall, and 13% less time reading unimportant mail. They are also more confident to bulk archive or delete email."
- **Sender rules** (Google, February 2024) [9][10]:
  - From 1 February 2024, anyone sending more than 5,000 messages a day must authenticate with SPF, DKIM and DMARC.
  - "Marketing messages and subscribed messages must support one-click unsubscribe".
  - Spam rate must stay below 0.30%.
  - The FAQ: "One-click unsubscribe is required only for marketing and promotional messages. … Transactional messages are excluded from this requirement." Google recommends "that you fulfill unsubscribe requests within 48 hours". Gmail shows unsubscribe links "only for messages that pass Google’s automated eligibility checks."
  - Yahoo's rules from February 2024 say "Honor unsubscribes within 2 days", "The Post (RFC 8058) method is highly recommended", and "Don't send bulk/marketing email from the same IPs you use to send user mail, transactional mail, alerts, etc." [11].

### 1.2 Apple Mail

- **Categories** arrived in iOS 18.2 (December 2024). Apple's privacy page: "When accessing your emails in the Mail app on iOS, categorization processing occurs entirely on-device." On iCloud.com, by contrast, "Apple processes certain email metadata, such as senders and email header information … This metadata does not include the body content of your emails." [12]
- **Learning is per sender** [13]:
  - Recategorising a sender: "Your choice applies to all current and future messages from the sender."
  - Transactions means "Keep track of your confirmations, receipts and shipping notices."
  - Time-sensitive mail in other categories "is also included in the Primary email list".
  - "Reset Manual Categorization … undoes any manual categorization."
- **Block** (iPhone User Guide, search excerpt [14]): mail from a blocked sender is moved to Trash. "The Blocked icon appears next to the sender's name in the message list in Mail and a banner is added to their emails to indicate they're blocked." Blocked mail is kept and labelled, not refused.
- **Unsubscribe.** Mail shows a "This message is from a mailing list" banner with Unsubscribe. Apple's own page on this could not be retrieved, so this rests on third-party guides. Community answers note that the sender decides how fast the unsubscribe takes effect.
- **Codes.** Since iOS 17, verification codes received in Mail can be autofilled and deleted after use (MacRumors, June 2023, secondary) [15]. Codes are a class to detect and protect.

### 1.3 Outlook: Sweep, Subscriptions, and Hotmail's "graymail" work

- **Sweep** [16] gives "options to automatically delete all incoming email from a particular sender", "to keep only the latest email," and "to delete email older than 10 days." "Sweep rules run once per day", while "Inbox rules run as soon as email arrives in your mailbox." The design is per-sender bulk actions with standing rules.
- **Subscriptions page** [17]: "Outlook.com examines incoming emails to determine if they are part of a subscription from the sender" and "looks for subscription identifiers in the message header". "You might not have the option to unsubscribe from certain emails if they have been filtered into junk mail."
- **Origin of the problem** (Hotmail, October 2011). Dick Craddock, quoted by NBC News, described graymail as newsletters, offers or notifications "that you just don't want anymore" [18]. Isacenkova and Balzarotti later cite "In 2012, Hotmail estimated that gray emails were the source of 75% of all spam complaints" [30].
- **Why per-user learning.** Terry Zink (Microsoft, 2012) [19]: "what is spam to one person is legitimate to another. And while a large proportion of some users may think a message is spam, say 85%, the other 15% wants that mail. Therefore, implementing rules to block the messages globally results in very high rates of false positives." And: "The solution is to provide the users tools to quickly and easily deal with their own mail streams."

### 1.4 Clean Email

- **Unsubscriber** [20][21]:
  - "Clean Email identifies unique subscriptions based on the unsubscribe link found in the message headers". Messages "with identical unsubscribe links in the headers are grouped together". The unit is the list, not the sender.
  - Actions: Unsubscribe (which moves existing messages to Trash by default, with a toggle), Keep Receiving, Keep and deliver to Read Later or a folder, and Pause.
  - It unsubscribes by mailing the sender, following header links and filling in forms. Because senders are slow, it traps their incoming mail in the meantime.
  - There is no true undo. Unblocking a list you unsubscribed from stops the trashing, but you may need to contact the sender to resume delivery (paraphrased from the help page).
- **Privacy claims:** it "processes only email headers to identify subscriptions", "automatically deletes temporary metadata after 45 days", and "never reads, sells, or shares your data" [20].
- **Screener** [22]: it "keeps them quarantined for your review instead of delivering them to your inbox". Allow: "New messages will be delivered to Inbox." Block: "New messages will be moved to Trash." "You can easily review the history of senders you have blocked or approved."

### 1.5 Leave Me Alone

- A privacy-focused unsubscribe service: you "see all of your subscription emails in one place, and unsubscribe from them with a single click".
- Its policy pages (search excerpts [23]) describe:
  - Gmail access "limited to gmail.modify";
  - storage of only "recipient and sender email addresses of the subscription emails that you have unsubscribed from, as well as timestamp", encrypted with AES256;
  - aggregate counts published on an "open page".
- I found no evidence that it has shut down.

### 1.6 SaneBox

- **Headers only:** it "only analyze[s] email headers, never downloading the full email body", and "the content of your emails never reaches our servers" [24]. It shows that sender-level learning works without bodies.
- **SaneBlackHole** [25]:
  - "Just drag any unwanted message into @SaneBlackHole." This "teaches SaneBox to always send future emails from that sender straight to SaneBlackHole."
  - Grace period: "Emails remain in SaneBlackHole for 7 days", then go to Trash.
  - Undo: drag a message back, or remove the training on the Trainings page, which also has a bulk remove.
  - An optional setting "allows you to automatically unsubscribe from mailing lists by training them to SaneBlackHole."

### 1.7 Per-sender screeners: HEY and Spark

- **HEY Screener** [26]:
  - "Choose who to hear from by selecting Yes or No for each new sender." "Senders aren’t notified when you screen them out. Your decision is private."
  - Undo is Screener History: "When you screen someone back in, you’ll see any emails they sent within the last 90 days." HEY keeps screened-out mail; it does not refuse it.
  - Batching by domain: "Screen all senders from the same domain in or out at once", but "It’s not possible to screen out all senders from some larger domains, such as @gmail.com."
  - Protection: "Add someone to your Contacts before their first email so they bypass The Screener."
- **Spark Gatekeeper** [27]:
  - "The first time someone emails you, you get to decide if you want to get emails from them again."
  - "The senders are not notified if you block them in Gatekeeper."
  - Bulk: "click the thumb-up to accept all the senders or a thumb-down to block them".
  - Unblock from the Blocked section with "Accept sender".

### 1.8 Encrypted providers: Proton and Tuta

- **Proton Newsletters view** (June 2025) [28]:
  - "We use multiple signals — like email headers — to identify newsletters."
  - Per sender: "Unread messages count" and "Number of emails received in the past 30 days (helps to identify potential spam)".
  - Sorting by Least read, Most read, Most frequent and others.
  - On unsubscribe: "Trash existing messages (optional)", "Archive existing messages (optional)", "Mark all as read (optional)".
  - An Unsubscribed tab lists "Senders you've opted out from"; "Apply to future messages" means "any upcoming messages from that sender will be automatically deleted."
  - "sometimes regular emails can be misclassified."
- **Proton's spam filter** (17 May 2016) runs on the server in plaintext before encryption [29]. Mail from outside providers is encrypted "with the recipient's public key before saving the messages"; "This gives us a very limited window to perform spam filtering on incoming messages". Each account has its own filter, which adjusts when users mark spam. Under a design rule that no service component sees plaintext, this model is not available.
- **Tuta's client-side filter** (9 March 2026) is the closest precedent [31]:
  - "our team has implemented a second filtering stage – a client filter".
  - It "uses machine learning on the user’s device", "based on the user’s individual actions: did they move emails from sender X to Spam or Inbox, and how many times."
  - "This learning takes place locally on the user’s device". "this training data is also synced end-to-end encrypted across the user’s logins".
  - "Moving emails into or out of the Spam folder also trains the system."
  - No model details or accuracy numbers are published.

### 1.9 Cautionary tale: Unroll.me (and others)

- **2015: swipe UI.** The iOS app used Tinder-style cards: swipe left to "send them straight to the garbage", up to "roll up" into a digest, right to "keep" (The Next Web, 5 November 2015) [32]. It is the clearest precedent for a cleanup carousel.
- **April 2017: Lyft receipts sold to Uber.** The New York Times (23 April 2017) reported that Slice, Unroll.me's parent, "collected its customers' emailed Lyft receipts from their inboxes" and "sold the anonymized data to Uber", which "used the data as a proxy for the health of Lyft's business". Slice's CEO: "it was heartbreaking to see that some of our users were upset to learn about how we monetize our free service" (CBS News, 24 April 2017) [33].
- **May 2018: EU exit.** "Because it was not designed to comply with all GDPR requirements, Unroll.Me will not be available to EU residents" (TechCrunch, 5 May 2018) [34].
- **August 2019: FTC settlement** [35]. Users who declined inbox access were told: "Don’t worry, this is just to watch for those pesky newsletters, we’ll never touch your personal stuff." Meanwhile e-receipts went to Slice. They can include "the user’s name, billing and shipping addresses, and information about products or services purchased." The order requires notice, and deletion "from both its own systems and Slice’s systems" unless the company obtains "affirmative, express consent".
- **Today:** NielsenIQ's panel page says "The consumer panel is recruited through a diverse portfolio of sources, including the popular Slice app" and "the Unroll Me service which reduces inbox clutter" (the acquisition was announced on 28 September 2021) [36]. unroll.me's footer reads "© 2026 Nielsen Consumer LLC." [37]
- **Same pattern, other products:**
  - Cleanfox's App Store listing: "We're a 100% free service published by NielsenIQ, which specializes in e-commerce market research", alongside "We never read or sell your personal emails". Its privacy labels list "User Content" and "Sensitive Info" as data linked to you [38].
  - In July 2018 the Wall Street Journal reported that Return Path staff read about 8,000 emails, and Edison employees read emails of hundreds of users, to train software. This is from secondary coverage; I did not read the WSJ article itself [39].
- **Lesson.** Third-party cleaners need full inbox access, and "free" was paid for with receipt data. An on-device cleaner that sends nothing to anyone is the product's differentiator, and the copy can say so plainly.

### 1.10 UX evidence: carousel or list, batching, undo, progress, decisions per session

- **Carousel or list.** Every big provider ships a list of senders with counts: Gmail, Outlook, Proton and Clean Email. Unroll.me shipped a card stack. HEY and Spark ask yes/no per sender inline, with bulk actions. I found **no published study comparing a swipe stack with a list** for this task.
- **Swipe** (NN/g, Angie Li, 12 February 2017) [40]:
  - "Lack of signifiers makes it unclear where the contextual swipe can be used."
  - "Burying key actions behind a contextual swipe prevents users from discovering them."
  - "Limit contextual swipe to destructive actions."
  - "support easy undo … Make sure that the undo option is highly salient on the screen".
  - "Do not overuse swipe gestures in your app."
  - So: visible buttons first, swipe as a shortcut.
- **Undo rather than confirmation** (Jakob Nielsen, NN/g, 18 February 2018) [41]: "Do not use confirmation dialogs for routine actions"; "if you cry wolf too many times, people will stop paying attention to the question"; "do go to great lengths to provide undo".
- **Progress indicators.** A meta-analysis of "32 randomized experiments" (Villar, Callegaro and Yang, 2013) found that "using a constant progress indicator does not significantly help reduce drop-offs"; "Fast-to-slow indicators reduced drop-offs, whereas slow-to-fast indicators increased drop-offs." [42] Put the quick, obvious decisions first so progress feels fast early.
- **Length and fatigue** (Galesic and Bosnjak, 2009, web survey) [43]: "the longer the stated length, the fewer respondents started and completed the questionnaire", and "answers to questions positioned later in the questionnaire were faster, shorter, and more uniform". In other words, later decisions get rubber-stamped.
- **Being asked over and over** (Amershi, Cakmak, Knox and Kulesza, AI Magazine, 2014) [44]:
  - "the constant stream of questions from the robot during the interaction was perceived as imbalanced and annoying", and led some to "turn their brain off".
  - "users are not necessarily willing to be simple oracles (i.e., repeatedly telling the computer whether it is right or wrong)".
  - "users preferred the teacher-triggered queries". The user should start the session.
- **Daily load in the wild** (Isacenkova and Balzarotti, ASIA CCS 2014, a challenge-response system with 10,025 active users) [30]: "users still manually check on average five to six messages per day", and "read and whitelist an average of 1.5 messages per day". Users "often (70%) take their decision based only on the sender field and subject line."
- **People rarely unsubscribe unaided** (Gamzu, Lewin-Eytan and Silberstein, WSDM 2018, Yahoo Mail; search excerpt) [45]: "unsubscriptions are performed by only 3% of the users", the option is triggered for "less than 2% of all mailing lists", and machine-generated mail is "more than 90% of non-spam mail traffic". The demand is real; the effort has to be tiny.
- **Triage order** (Sarrafzadeh, Hassan Awadallah and Shokouhi, CHIIR 2019) [46]: "users tend to handle emails that are easy to delete or archive first (corresponding to 46% of all responses)".
- **Decisions per session.** No published figure exists for cleanup flows. The evidence above supports short sessions the user starts, of roughly 10 to 15 sender decisions, ordered big-wins-first and resumable. The exact number is a judgement and should be tuned on the device from completion and undo rates.

### 1.11 Recommended flow

1. **Entry.** A home line or badge ("14 senders to review") that the user taps. It never interrupts. The first run works through the backlog in batches, then a weekly trickle follows.
2. **Batch.** About 12 senders, sorted by volume × low engagement, so the first cards are the easy, high-volume ones. Always offer "Done for now"; progress persists.
3. **The card is one sender or one list**, never one message. It shows:
   - display name and address;
   - a verified badge (DMARC-aligned pass) or "Not verified";
   - a kind chip: "Mailing list", "Likely spam" or "Notifications";
   - volume ("18 emails in 30 days"), engagement ("you opened 1"), and first seen;
   - two or three recent subjects, decrypted locally;
   - one or two reasons in plain words.
4. **Actions.** Keep, Unsubscribe and block (list mail), Block (likely spam, with no unsubscribe), and Later. Swipe is a shortcut only. Tapping Unsubscribe is the user consent that RFC 8058 requires.
5. **Undo.** A salient toast after each card. The unsubscribe request and the server-side block are sent only when the toast expires. A Decisions history (like HEY's Screener History, Clean Email's history and SaneBox's Trainings) allows unblock and shows what was unsubscribed.
6. **Bulk.** "Keep the rest" ends a batch quickly. There is no bulk block across unrelated senders.
7. **End.** A summary ("7 unsubscribed, 5 kept, about 60 fewer emails a month") with a link to the Blocked list.
8. **A list view** ("All subscriptions", sortable like Gmail and Proton) for power users and for reviewing decisions. Card and list read the same decision store.

---

## 2. Signals for "list" and "spam" without a server reading content

### 2.1 List headers

- **List-Unsubscribe and List-Subscribe** (RFC 2369, July 1998) [47]. List-Unsubscribe describes the command "to directly unsubscribe the user (removing them from the list)". List-Subscribe describes the command "to directly subscribe the user (request addition to the list)", which gives a way back after an unsubscribe. On consent: "It is required that the user have a chance to confirm any action before it is executed."
- **One-click unsubscribe** (RFC 8058, January 2017) [48]:
  - "The List-Unsubscribe and List-Unsubscribe-Post headers MUST be covered by the signature" (DKIM).
  - "The POST request MUST NOT include cookies, HTTP authorization, or any other context information."
  - Receivers must not POST without user consent, and "The mail sender MUST NOT return an HTTPS redirect."
  - Security considerations: a successful unsubscribe tells the sender the address is valid.
- **List-Id** (RFC 2919) gives a stable list identity. Clean Email keys a subscription on the List-Unsubscribe target [21], and Outlook looks for "subscription identifiers in the message header" [17].
- **Precedence and Auto-Submitted** (RFC 3834, August 2004) [49]:
  - "Precedence is not a standard header field, and its use and interpretation vary widely in the wild."
  - Auto-Submitted: auto-generated "SHOULD be used on messages generated by automatic (often periodic) processes".
  - Responders "MAY ignore any subject message with a List-* field".
  - In practice Precedence: bulk is rare. The gray-mail study found it "used only in a few messages" [30].
- **How common list headers are** [30]:
  - List-Unsubscribe was on 0.6% of spam messages (10% of spam campaigns), against 43% of legitimate bulk messages (51% of legitimate campaigns).
  - "spoofing the Unsubscribe header is extremely easy and could be done with minimal additional costs for spammers."
  - So list headers show that mail is list mail only when they are DKIM-signed by an aligned domain.

### 2.2 Authentication and reputation

- **DMARC** is now RFC 9989 (May 2026, Proposed Standard), which obsoletes RFCs 7489 and 9091 [50]. Gmail and Yahoo require SPF, DKIM and DMARC from bulk senders, and Gmail requires the From domain to be "aligned with either the SPF domain or the DKIM domain" [9][11]. Legitimate bulk mail is therefore almost always authenticated, and an unauthenticated "brand" is a strong spam or phishing signal.
- **Trusting the edge's verdict** (RFC 8601, May 2019) [51]. The receiving MTA "MUST delete any discovered instance of this header field" that claims its own authserv-id, because "A malicious user or agent could forge a header field using the DNS domain of a receiving ADMD". The device should trust only Authentication-Results stamped with Burner's own authserv-id.
- **Allow lists override filtering**, so they must be authentication-gated:
  - Google Workspace: "Create an address list of approved senders so messages from these users bypass Gmail's spam filters" [52].
  - Microsoft documents that allow entries for spoofed senders can let mail through when authentication fails, and recommends periodic review (search excerpt [53]).
  - DKIM replay (re-sending a validly signed message to new recipients) is an open IETF problem [54]. "Approved" should mean "deliver to the inbox", not "skip phishing checks".
- **Reputation without content.** The edge already sees connecting IPs and envelope senders and can use public blocklists, as Proton does at stage one [29]. Per-sender blocks help little against botnet spam: the within-campaign sender-domain similarity score is 0.31 for botnet campaigns, against 0.96 to 0.99 for commercial and newsletter campaigns [30]. Blocking works for stable identities (lists), while rotating spam needs the filter.

### 2.3 The user's history with the sender (all local)

- **Read rate and volume.** These drive Gmail's suggestions ("how many emails you get from a sender" and how many you open [5]), Gmail's and Proton's sorting [1][28], and Priority Inbox's social features [8]. Use the local read state, never tracking pixels.
- **Contacts and correspondence.** HEY lets contacts bypass the Screener [26]. Thunderbird: "Senders whose email address is in a whitelisted address book are exempt and will not be automatically marked as junk by Thunderbird" (search excerpt [55]). Replies to a thread, and senders the user has written to, are stronger still.
- **Deleting unread, first seen, sudden bursts.** These are cheap engagement features for ranking.

### 2.4 On-device content classification

- **Classic Bayes** (Paul Graham, "A Plan for Spam", August 2002) [56]. To bias against false positives, "a good way to do it is to double all the numbers in good". On his own mail he reported "we now miss less than 5 per 1000 spams, with 0 false positives". It is per-user, explainable through the tokens that drove the score, and cheap.
- **Three bands.** SpamBayes classifies into ham, unsure and spam using ham_cutoff and spam_cutoff (2002 mailing list) [57]. The carousel is a natural home for "unsure" plus list mail.
- **Online logistic regression** (Goodman and Yih, CEAS 2006) [58] uses "the words in the body and headers of each message as features" and is trained by "online gradient descent of a logistic regression model". On the TREC Enron corpus it would have been "the best for the Ham at .1% measure". It is simple, incremental and per-user.
- **Small language models.** Spam-T5 (Labonne and Moran, April 2023) found that LLMs beat Naive Bayes and LightGBM "in the majority of cases … particularly in few-shot scenarios" [59]. But LLM spam filters are "susceptible to the adversarial and data poisoning attacks" (Tang and Li, April 2025) [60], and mail text can carry prompt injection.
  - On-device runtimes exist. Apple's Foundation Models framework (WWDC 2025) says its on-device model is "optimized for use cases like summarization, extraction, classification" [61], and Tuta ships on-device ML [31].
  - Use a small model only to label the kind of mail (receipt, code, newsletter) and to rank the uncertain band, never as the sole reason to block.

### 2.5 Recommended explainable scheme

**At the edge (the server sees envelope and headers only):**
- SPF, DKIM and DMARC checks.
- Stamp Authentication-Results and strip any forged copies.
- Refuse blocked sender keys during the SMTP session.

**On the device, in order. The first rule that applies decides, and each rule carries a reason string.**

1. **User decision** for this sender key:
   - Keep means the inbox, but only if authentication passes for the same key.
   - Block means the key is on the server's block list.
   - An unverified sender can be kept for its current messages, but never gets an always-deliver rule.
2. **Protected, never on a card:**
   - in contacts, written to, or replied to;
   - a verification code or security alert ("new sign-in", "password reset");
   - receipt, order, shipping, bill, statement or booking, including schema.org Order and ParcelDelivery markup [62];
   - the Transactions category.
3. **Kind:**
   - List mail: List-Unsubscribe or List-Id signed by an aligned DKIM domain, or Auto-Submitted: auto-generated with ESP markers.
   - Person, notification, or likely spam (unauthenticated, no list headers, new sender).
4. **Engagement score:** volume, read rate, replies, deleted unread, first seen.
5. **Per-user content model** (online logistic regression or Naive Bayes, optionally a small LLM tagger). It only orders the queue and picks the chip in the uncertain band.

**Each card shows the top two facts**, for example: "Mailing list · verified · 23 emails since June, none opened", or "Not verified · new sender · similar to mail you blocked".

---

## 3. Learning from decisions

### 3.1 Recording decisions as labels

- **A record per decision:**
  - the sender key: List-Id or List-Unsubscribe target, From address, DKIM d= domain;
  - the decision (keep, unsubscribe and block, block, later);
  - the time, and the authentication state at decision time;
  - a snapshot of the card's facts;
  - the last few messages from the sender as labelled content examples.
- **Weighting.** Give explicit decisions more weight than implicit signals, as Priority Inbox does: "a manual correction by a user is given a higher value of C" [8].
- **Labels at the sender level suit users.** In a study where users corrected a Naive Bayes email classifier word by word, "the most frequent barriers our participants encountered were Selection barriers (40% of all barriers), that is, selecting the right words or messages to modify" (Kulesza et al., 2011) [63]. Ask for sender decisions; derive token updates behind the scenes.

### 3.2 Per-user or shared learning, and privacy

- **Per-user wins on graymail.** Priority Inbox's error fell from 45% to 38% to 31% with personalisation [8], and Zink's 85/15 example shows why global rules fail on graymail [19].
- **Where precedents learn:**
  - Gmail learns from reports by receiving "a copy of the email" [6].
  - Proton learns per account on its servers [29].
  - Tuta learns on the device and syncs the training data end-to-end encrypted across the user's logins [31].
  - Apple categorises on the device in iOS Mail [12].
- **Federated learning** "leaves the training data distributed on the mobile devices" and learns a shared model from aggregated updates (McMahan et al., 2016/2017) [64]. But training data can be reconstructed from shared gradients ("Deep Leakage from Gradients", Zhu, Liu and Han, NeurIPS 2019) [65].
- **Local differential privacy** works when "many people submit data, the noise that has been added averages out" (Apple, December 2017, with ε = 4 in its examples) [66]. That needs a large population and fits popular items, not one person's graymail.
- **Recommendation:**
  - Ship a base model trained only on public or consented corpora, plus a per-user additive model trained on the device (the Priority Inbox design).
  - Sync decisions and model state end-to-end encrypted between the user's own devices.
  - No cross-user learning by default.
  - What leaves the device: the block list, needed for refusal at SMTP time and best stored as keyed hashes of sender keys; the unsubscribe request; and the metadata the edge already sees.
  - Any later shared learning should be opt-in, use secure aggregation and differential privacy, and cover only coarse features, never text.

### 3.3 How decisions affect future mail

- **Keep (approve):**
  - always to the inbox, but only while authentication passes for that key;
  - never shown on a card again;
  - still subject to phishing and malware checks;
  - precedents: HEY "Yes", Spark accept, Clean Email "New messages will be delivered to Inbox" [22][26][27].
- **Unsubscribe and block:**
  - Send the one-click POST (RFC 8058) only if DKIM covers List-Unsubscribe and List-Unsubscribe-Post, with no cookies, from the device through the privacy network or from the edge. Otherwise send the mailto request from the same burner address. If neither exists, block only.
  - Add the key to the block list.
  - Precedent: Gmail sends mail that arrives after an unsubscribe to Spam with a reason banner [3], and Clean Email traps it while the sender processes the request [21]. Senders get 48 hours to 2 days under Gmail and Yahoo, and 10 business days under CAN-SPAM [10][11][67].
- **Block (likely spam):** block only, never unsubscribe. RFC 8058 notes that unsubscribing confirms the address [48], and RFC 5321 notes that "accepting a message may trigger additional undesirable traffic by providing verification of the address" [68].
- **Refusal ("bounce") done right** (RFC 5321, §6.1 and §6.2) [68]:
  - Reject during the SMTP transaction with a 5xx code, so that the sending MTA writes the bounce.
  - After acceptance, "If there is a delivery failure after acceptance of a message, the receiver-SMTP MUST formulate and mail a notification message". For spam with forged senders that notification is backscatter, and the RFC adds that "rejection ("bounce") messages SHOULD NOT be sent unless the receiving site is confident that those messages will be usefully delivered".
  - Never accept and then bounce.
- **Precedents keep the mail.** Every mainstream product quarantines blocked mail instead of refusing it: Gmail to Spam, Apple to Trash, SaneBox for 7 days, HEY for 90 days, Clean Email to Trash. Burner's choice to refuse is stricter than any precedent, so undo matters more (section 4.1).

### 3.4 Evaluation (on the device, never uploaded)

- **Measure the two errors separately.** Cormack and Lynam (ACM TOIS, 2007) [69]: "Ham and spam misclassification proportions should be reported separately. Accuracy, weighted accuracy, and precision should be avoided as primary evaluation measures". "Each case of ham misclassification should be examined to ascertain its cause and potential impact."
- **Their evaluation idealised the user.** They assumed the recipient "accurately and immediately reported all misclassified messages to the filter". Real users do not, so use proxies:
  - **Regret:** undos, unblocks, keeps after a suggested block, and "not spam" rescues within 30 and 90 days. This is the headline false-positive metric.
  - **Misses:** senders the user blocks or reports by hand that were never suggested.
  - **Card mix:** the share of cards kept, unsubscribed, blocked or skipped. A very high keep rate means the queue is too aggressive.
  - **Completion:** how many cards per session before "Done for now", used to tune the batch size.
- **Evaluate in time order.** Train on the past and test on later decisions (the online method of the TREC spam track [69]), never on random splits.

### 3.5 Avoiding feedback loops

- **The loops:**
  - **Selection.** Sculley et al. (NIPS 2015): "A model may directly influence the selection of its own future training data. … It is possible to mitigate these effects by using some amount of randomization, or by isolating certain parts of data from being influenced by a given model." [70] Priority Inbox measured presentation bias: "accuracy to be 2 or 3% higher for active Priority Inbox users" [8].
  - **Self-training.** Cormack and Lynam's "SA-Unsupervised" setup fed "its own judgement … back to itself as if it were the gold standard"; it helped less than real feedback [69].
  - **Noisy labels.** "user-generated actions on gray emails are erroneous and thus are inaccurate to use for prediction". Scam campaigns were whitelisted almost as often as commercial ones (2.25 against 2.9 emails per campaign) [30].
  - **Poisoning.** A dictionary attack (spam stuffed with legitimate words, which the user then trains as spam) can "render it useless--even if the adversary's access is limited to only 1% of the training messages". The RONI defence (Reject On Negative Impact) "identifies 100% of the attack emails without flagging any non-attack emails" (Nelson et al., LEET 2008) [71].
- **Mitigations:**
  1. Train only on explicit decisions and strong implicit signals such as replies, never on the model's own predictions.
  2. Add one or two randomly chosen or most uncertain senders to each batch and flag them in the log for unbiased evaluation.
  3. Let sender-level features dominate. Cap per-token weight and per-message token count.
  4. Before accepting a model update, check it against the protected set (contacts' and approved senders' recent mail) and reject any update that would flag those (a RONI-style gate).
  5. The model never blocks or refuses mail on its own. Refusal needs a user decision.
  6. Blocks stay scoped to the key. Never generalise one block to an ESP's shared domain or an organisation's whole domain.
  7. Unverified senders cannot earn always-deliver, so a scam "Keep" cannot become a standing exception.

---

## 4. Mistakes

### 4.1 Undoing a block or an unsubscribe

- **Block.** Precedents undo cleanly because they kept the mail (section 3.3). With refusal, mail that was bounced is gone. Refused mail also has consequences at the sender:
  - Mailchimp: "In most cases, hard bounced email addresses are cleaned from your audience automatically and immediately. Cleaned addresses will be excluded from all future sends." (search excerpt) [72]
  - Amazon SES adds hard-bounced addresses to the account suppression list, and they "remain there until you remove them" (search excerpt) [73].
  - So an unblock restores acceptance, but a list, a bank or a shop may already have stopped sending.
- **Unsubscribe.** No product offers a real undo. Clean Email says the sender may need to be contacted [21], and Gmail documents none [3]. Store List-Subscribe or List-Help [47] or the sender's website at decision time, and offer "Resubscribe" as a link, not a promise.
- **Design:**
  - an undo toast before anything leaves the device (5 to 10 seconds, or until the next card);
  - a Decisions history with Unblock;
  - for a sender that ever sent transactional mail, a confirmation that names the consequence ("Mail from this sender will be refused and the sender told it bounced; they may stop sending"). That is the one place where a confirmation beats undo [41].

### 4.2 Showing why a message was flagged

- **Use Gmail's banner style:** short, factual and per cause, for example "You tried to unsubscribe from this sender" or "Messages from an unconfirmed sender" [6].
- **Give context and the system's guess, not a confidence number.** Rosenthal and Dey found that "the highest labeling accuracy occurred when the system provided sufficient contextual features and current predictions without uncertainty information" (via Amershi et al. [44]).
- **Explanations pay off.** Explanatory debugging (EluciDebug, a text classifier) increased participants' understanding "by 52%", and they corrected the system's mistakes "up to twice as efficiently" (Kulesza, Burnett, Wong and Stumpf, IUI 2015; search excerpt) [74].
- **Keep reasons at the sender level and in plain words.** Users struggle to fix word-level features [63].

### 4.3 Protecting important mail

- **The cost is uneven.** "Ham misclassification poses a serious risk; were the recipient to fail to retrieve the misclassified message from the spam file, it would be lost" [69]. With refusal there is no spam file to check.
- **Where errors land.** "advertising, cold call, and delivery messages each represent a small proportion of overall ham and a disproportionately large number of misclassifications. Personal messages represent disproportionately few misclassifications, while transaction, list, and news fall in between." [69]
- **Never put these on a card:**
  - contacts, correspondents and reply threads [26][55];
  - verification codes and security alerts [15];
  - transactional mail in the CAN-SPAM sense [67]: messages that facilitate or confirm a transaction; warranty, recall, safety or security information; account, subscription or loan changes and balances; employment and benefits; and delivery of goods or services. Detect these with keywords, schema.org Order and ParcelDelivery markup [62], and the absence of list headers;
  - Apple's practical pattern: a Transactions category, and time-sensitive mail always in Primary [13].
- **Banks and other high-value senders** (a sender has sent statements, codes or alerts within the last year): offer "Unsubscribe from this list" only, never "Block sender".

### 4.4 Transactional and marketing mail from the same sender

- **Separate streams are best practice.** M3AAWG (Sending Domains BCP, October 2019) [75]:
  - "Receivers request (and may require) that different types of email traffic be separated when possible, distinguishing between, for example, bulk marketing, one-to-one prospection, transactions (welcome, order confirmation, etc.), monthly statements, and the like."
  - "It is strongly recommended that senders assign a separate subdomain of the main domain name for each distinct sending purpose."
  - But "sending from different subdomains does not mean that the visible From: must also use the subdomain", and "for smaller volumes of email, it is acceptable to use different local parts of the sender address."
  - Yahoo asks senders to keep marketing apart from transactional mail by IP [11], and Gmail exempts transactional mail from one-click unsubscribe [10].
- **Mixed messages count as commercial.** Under the FTC's primary-purpose test, a message is commercial if "a recipient reasonably interpreting the subject line would likely conclude that the message contains an advertisement" or if transactional content "does not appear mainly at the beginning" [67].
- **Rule.** Key every decision on the narrowest identity: List-Id, else the List-Unsubscribe target, else the From address plus the DKIM d= domain. Never key on the visible From domain alone. Unsubscribing from a shop's newsletter must not refuse its order confirmations. Gmail's warning that an unsubscribe "might only unsubscribe you from a single mailing list from the sender" shows that lists are the real unit [4].

---

## 5. Gaps and open points

- No published metric was found for how many cleanup decisions people tolerate per session, and no study comparing a card stack with a list for this task. The 10 to 15 per batch above is a judgement from adjacent evidence [30][42][43][44].
- Gmail's "30 days unopened" trigger for suggestions is reported only by third parties.
- Tuta publishes no model type, features or accuracy figures.
- The WSJ 2018 article, Apple's own unsubscribe page, Mozilla's Thunderbird page, the Kulesza 2015 abstract and the Gamzu 2018 paper were read through secondary coverage or search excerpts, as marked.
- **Design tension:** refusing blocked mail at the server needs a block list there. That reveals the user's decisions, though not mail content, to the server. Keyed hashes limit exposure if the data store leaks, but not to the live server, which sees each sender at delivery anyway.

---

## 6. Sources

1. Google, "Declutter your inbox with Gmail's newest feature", Chris Doan, 2025-07-08. https://blog.google/products/gmail/new-manage-subscriptions-unsubscribe/
2. Google Workspace Updates, "Manage email subscriptions in Gmail", 2025-07-08. https://workspaceupdates.googleblog.com/2025/07/manage-email-subscriptions-in-gmail.html
3. Gmail Help, "Manage your subscriptions in Gmail" (accessed 2026-12-10). https://support.google.com/mail/answer/15621070
4. Gmail Help, "Unsubscribe from an email" (accessed 2026-12-10). https://support.google.com/mail/answer/15433283
5. Google Workspace blog, new Gmail security and intelligent features, David Thacker, 2018-04-25. https://workspace.google.com/blog/product-announcements/new-security-and-intelligent-features-new-gmail-means-business
6. Gmail Help, "Mark or unmark Spam in Gmail" (accessed 2026-12-10). https://support.google.com/mail/answer/1366858
7. Google Workspace blog, "Ridding Gmail of 100 million more spam messages with TensorFlow", Neil Kumaran, 2019-02-06. https://workspace.google.com/blog/product-announcements/ridding-gmail-of-100-million-more-spam-messages-with-tensorflow
8. D. Aberdeen, O. Pacovsky, A. Slater, "The Learning Behind Gmail Priority Inbox", Google, 2010. https://storage.googleapis.com/gweb-research2023-media/pubtools/pdf/36955.pdf
9. Google Workspace Admin Help, "Email sender guidelines" (bulk rules from 2024-02-01; accessed 2026-12-10). https://support.google.com/a/answer/81126
10. Google Workspace Admin Help, "Email sender guidelines FAQ" (accessed 2026-12-10). https://support.google.com/a/answer/14229414
11. Yahoo, "Sender Best Practices" (enforcement from February 2024; accessed 2026-12-10). https://senders.yahooinc.com/best-practices/
12. Apple, "Mail Categorization & Privacy" (accessed 2026-12-10). https://www.apple.com/legal/privacy/data/en/mail-categorization/
13. Apple, iCloud User Guide, "Use categories in Mail on iCloud.com" (accessed 2026-12-10). https://support.apple.com/en-ca/guide/icloud/mmafbebd3108/icloud
14. Apple, iPhone User Guide, "Flag or block emails in Mail on iPhone" (search excerpt). https://support.apple.com/guide/iphone/flag-or-block-emails-iph3caefa61/ios
15. MacRumors, "iOS 17 Can Automatically Clean Up Verification Codes…", 2023-06-05 (secondary). https://www.macrumors.com/2023/06/05/ios-17-verification-code-automatic-clean-up/
16. Microsoft Support, "Organize your inbox with Archive, Sweep, and other tools in Outlook on the web" (accessed 2026-12-10). https://support.microsoft.com/office/49b26f63-6399-4b4a-a580-14b9b1efe96d
17. Microsoft Support, "How to manage email subscriptions in Outlook.com" (accessed 2026-12-10). https://support.microsoft.com/en-us/office/how-to-manage-email-subscriptions-in-outlook-com-26c8f447-2141-4bff-8781-80a4e6b7f0c8
18. NBC News, "Hotmail looks to eliminate 'graymail'", October 2011. https://www.nbcnews.com/news/world/hotmail-looks-eliminate-graymail-flna120295
19. T. Zink (Microsoft), "Hotmail looking to combat gray mail", 2012 (archived MSDN blog). https://learn.microsoft.com/en-gb/archive/blogs/tzink/hotmail-looking-to-combat-gray-mail
20. Clean Email, "Unsubscriber" (accessed 2026-12-10). https://clean.email/unsubscriber
21. Clean Email Help, "Unsubscriber" (accessed 2026-12-10). https://clean.email/help/tools/unsubscriber
22. Clean Email Help, "Screener" (accessed 2026-12-10). https://clean.email/help/tools/screener
23. Leave Me Alone, Privacy Policy and its history (search excerpts). https://leavemealone.com/es/privacy
24. SaneBox Help 223, "Privacy & Security: Can SaneBox read my email?" (accessed 2026-12-10). https://www.sanebox.com/help/223-privacy-security-can-sanebox-read-my-email
25. SaneBox Help 235, "SaneBlackHole" (accessed 2026-12-10). https://www.sanebox.com/help/235-saneblackhole-what-do-i-do-with-my-saneblackhole-folder
26. HEY Help, "The Screener" (accessed 2026-12-10). https://help.hey.com/article/722-the-screener
27. Spark Help, "Accept or block new senders" (accessed 2026-12-10). https://sparkmailapp.com/help/set-up-focus/accept-or-block-new-senders
28. Proton Support, "Newsletters view" (accessed 2026-12-10); launch June 2025 per Android Authority. https://proton.me/support/mail-newsletters-view
29. Proton blog, "How encrypted email spam filtering works", 2016-05-17. https://proton.me/blog/encrypted-email-spam-filtering
30. J. Isacenkova, D. Balzarotti, "Shades of Gray: A Closer Look at Emails in the Gray Area", ASIA CCS 2014. https://www.s3.eurecom.fr/docs/asiaccs14_grayspam.pdf
31. Tuta blog, "Tuta improved spam filters", 2026-03-09. https://tuta.com/blog/tuta-improved-spam-filters
32. The Next Web, "Unroll.me's iOS app lets you swipe left on … email subscriptions", 2015-11-05. https://thenextweb.com/news/unroll-mes-ios-app-lets-you-swipe-left-on-annoying-ass-email-subscriptions
33. CBS News MoneyWatch, Unroll.me backlash, 2017-04-24 (on the NYT report of 2017-04-23). https://www.cbsnews.com/news/unroll-me-uber-privacy-touting-email-service-backlash
34. TechCrunch, "Unroll.me to close to EU users saying it can't comply with GDPR", 2018-05-05. https://techcrunch.com/2018/05/05/unroll-me-to-close-to-eu-users-saying-it-cant-comply-with-gdpr/
35. FTC press release, "Operator of Email Management Service Settles FTC Allegations…", 2019-08-08. https://www.ftc.gov/node/47889
36. NielsenIQ, "Rakuten Intelligence joins NielsenIQ" (acquisition announced 2021-09-28). https://nielseniq.com/global/en/landing-page/rakuten-intelligence-joins-nielseniq/
37. unroll.me home page footer (accessed 2026-12-10). https://unroll.me/
38. Apple App Store, "Cleanfox" listing (accessed 2026-12-10). https://apps.apple.com/app/id1136298377
39. MacRumors, "Some Third-Party Email Apps Let Employees Read User Emails" (on WSJ, 2018-07-02). https://macrumors.com/2018/07/02/third-party-email-apps-reading-user-emails
40. A. Li, "Using Swipe to Trigger Contextual Actions", Nielsen Norman Group, 2017-02-12. https://www.nngroup.com/articles/contextual-swipe/
41. J. Nielsen, "Confirmation Dialogs Can Prevent User Errors (If Not Overused)", Nielsen Norman Group, 2018-02-18. https://www.nngroup.com/articles/confirmation-dialog/
42. A. Villar, M. Callegaro, Y. Yang, "Where Am I? A Meta-Analysis of Experiments on the Effects of Progress Indicators for Web Surveys", Social Science Computer Review 31(6), 2013. https://research.google/pubs/where-am-i-a-meta-analysis-of-experiments-on-the-effects-of-progress-indicators-for-web-surveys/
43. M. Galesic, M. Bosnjak, "Effects of Questionnaire Length on Participation and Indicators of Response Quality in a Web Survey", Public Opinion Quarterly 73(2), 2009. https://academic.oup.com/poq/article-abstract/73/2/349/1915740
44. S. Amershi, M. Cakmak, W. B. Knox, T. Kulesza, "Power to the People: The Role of Humans in Interactive Machine Learning", AI Magazine 35(4), 2014. https://hcrlab.cs.washington.edu/assets/pdfs/2015/amershi2015aimag.pdf
45. I. Gamzu, L. Lewin-Eytan, N. Silberstein, "Unsubscription: A Simple Way to Ease Overload in Email", WSDM 2018, doi:10.1145/3159652.3159698 (search excerpt). https://dl.acm.org/doi/10.1145/3159652.3159698
46. B. Sarrafzadeh, A. Hassan Awadallah, M. Shokouhi, "Exploring Email Triage: Challenges and Opportunities", CHIIR 2019. https://www.microsoft.com/en-us/research/uploads/prod/2019/02/Email_Triage_CHIIR19.pdf
47. RFC 2369, "The Use of URLs as Meta-Syntax for Core Mail List Commands…", July 1998. https://www.rfc-editor.org/rfc/rfc2369.html
48. RFC 8058, "Signaling One-Click Functionality for List Email Headers", January 2017. https://www.rfc-editor.org/rfc/rfc8058.html
49. RFC 3834, "Recommendations for Automatic Responses to Electronic Mail", August 2004. https://www.rfc-editor.org/rfc/rfc3834.html
50. RFC 9989, "Domain-Based Message Authentication, Reporting, and Conformance (DMARC)", May 2026. https://www.rfc-editor.org/info/rfc9989
51. RFC 8601, "Message Header Field for Indicating Message Authentication Status", May 2019. https://www.rfc-editor.org/rfc/rfc8601.html
52. Google Workspace Admin Help, "Allowlists, denylists, and approved senders" (accessed 2026-12-10). https://knowledge.workspace.google.com/admin/gmail/advanced/allowlists-denylists-and-approved-senders
53. Microsoft Learn, Defender for Office 365 email authentication operations guide (search excerpt). https://learn.microsoft.com/en-us/defender-office-365/email-auth-sec-ops-guide
54. IETF, draft-ietf-dkim-replay-problem, 2023. https://www.ietf.org/archive/id/draft-ietf-dkim-replay-problem-00.html
55. Mozilla Support, "Thunderbird and Junk / Spam Messages" (search excerpt; page behind a JS challenge). https://support.mozilla.org/en-US/kb/thunderbird-and-junk-spam-messages
56. P. Graham, "A Plan for Spam", August 2002. https://www.paulgraham.com/spam.html
57. SpamBayes mailing list, ham/unsure/spam cutoffs, October 2002. https://www.python.org/pipermail/spambayes-checkins/2002-October/000306.html
58. J. Goodman, W. Yih, "Online Discriminative Spam Filter Training", CEAS 2006. https://www.microsoft.com/en-us/research/wp-content/uploads/2016/02/GoodmanYih-ceas06.pdf
59. M. Labonne, S. Moran, "Spam-T5: Benchmarking Large Language Models for Few-Shot Email Spam Detection", arXiv:2304.01238, April 2023. https://arxiv.org/abs/2304.01238
60. Q. Tang, X. Li, "An Investigation of Large Language Models and Their Vulnerabilities in Spam Detection", arXiv:2504.09776, April 2025. https://arxiv.org/abs/2504.09776
61. Apple, WWDC25 session 286, "Meet the Foundation Models framework", June 2025. https://developer.apple.com/videos/play/wwdc2025/286/
62. Google for Developers, "Email Markup overview" (accessed 2026-12-10). https://developers.google.com/workspace/gmail/markup/overview
63. T. Kulesza et al., "Why-Oriented End-User Debugging of Naive Bayes Text Classification", ACM TiiS 1(1), October 2011. https://faculty.washington.edu/ajko/papers/Kulesza2011EndUserDebugging.pdf
64. H. B. McMahan et al., "Communication-Efficient Learning of Deep Networks from Decentralized Data", arXiv:1602.05629 (2016; AISTATS 2017). https://arxiv.org/abs/1602.05629
65. L. Zhu, Z. Liu, S. Han, "Deep Leakage from Gradients", NeurIPS 2019. https://arxiv.org/abs/1906.08935
66. Apple Differential Privacy Team, "Learning with Privacy at Scale", 2017-12-06. https://machinelearning.apple.com/research/learning-with-privacy-at-scale
67. FTC, "CAN-SPAM Act: A Compliance Guide for Business", August 2023 (edited January 2024). https://www.ftc.gov/business-guidance/resources/can-spam-act-compliance-guide-business
68. RFC 5321, "Simple Mail Transfer Protocol", October 2008, §6.1–6.2. https://www.rfc-editor.org/rfc/rfc5321.html
69. G. V. Cormack, T. R. Lynam, "Online Supervised Spam Filter Evaluation", ACM TOIS 25(3), July 2007. https://cormack.uwaterloo.ca/spamcormack06.pdf
70. D. Sculley et al., "Hidden Technical Debt in Machine Learning Systems", NIPS 2015. https://proceedings.neurips.cc/paper/2015/file/86df7dcfd896fcaf2674f757a2463eba-Paper.pdf
71. B. Nelson et al., "Exploiting Machine Learning to Subvert Your Spam Filter", USENIX LEET 2008. https://www.usenix.org/legacy/events/leet08/tech/full_papers/nelson/nelson_html/
72. Mailchimp Help, "Soft vs. Hard Bounces" (search excerpt). https://mailchimp.com/help/soft-vs-hard-bounces/
73. Amazon SES Developer Guide, "Using the Amazon SES account-level suppression list" (search excerpt). https://docs.aws.amazon.com/ses/latest/DeveloperGuide/sending-email-suppression-list.html
74. T. Kulesza, M. Burnett, W.-K. Wong, S. Stumpf, "Principles of Explanatory Debugging to Personalize Interactive Machine Learning", IUI 2015, doi:10.1145/2678025.2701399 (search excerpt of the City repository record). https://openaccess.city.ac.uk/id/eprint/13819/
75. M3AAWG, "Sending Domains Best Common Practices", October 2019. https://www.m3aawg.org/SendingDomsBCP
