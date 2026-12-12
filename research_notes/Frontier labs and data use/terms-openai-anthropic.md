# What OpenAI and Anthropic do with the data people send them: consumer vs business vs API, and the 2025–2026 changes

Checked 2026-12-11. Prepared for a product-copy decision.

## Method and conventions

- Primary sources were downloaded with curl or read as the vendors' own Markdown twins of their docs pages. Downloads are kept with the research, outside the repository. Quotes from those copies are verbatim.
- **Page dates:**
  - OpenAI help-center pages show only relative dates ("Updated: 3 days ago"). The absolute date given here is the page's `updatedAt` field, converted from the page source.
  - Anthropic privacy-center and support pages carry `lastUpdatedDate` / `dateModified`.
  - Docs pages with no date are marked "no page date; fetched 2026-12-11".
- Quotes marked "(press, via fetch tool)" came through a summarising fetch tool, not a raw download. Treat their exact wording as close, not guaranteed. Press is used only for dates and events.
- No web search results were relied on without opening the page, except where marked "(search summary, not opened)". The session's web-search budget ran out partway through; every later lookup was a direct fetch of a known URL.

---

## OpenAI

### O1. Consumer plans (Free, Go, Plus, Pro)

**Training: on by default, opt-out setting "Improve the model for everyone"**
- "On personal workspaces with ChatGPT Free, Plus, or Pro, data sharing is enabled by default. You can turn off Improve the model for everyone and keep your chat history." Path: Settings > Data controls. Signed-out users: "Your choice is saved in that browser." — [Data controls in ChatGPT](https://help.openai.com/en/articles/7730893-data-controls-in-chatgpt) (updated 2026-12-08).
- "When you use our services for individuals (Free, Plus, Pro), we may use your content to train our models. … To opt out, turn off Improve the model for everyone under Settings > Data controls in ChatGPT, or select Do not train on my content in our Privacy Portal." "After you opt out, we won’t use your new conversations to improve our models." — [How your data is used to improve model performance](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance) (updated 2026-12-04).
- **Go:** the default sentence above names Free, Plus and Pro, not Go. The Go page says: "OpenAI may use conversations to improve model performance and safety. You can opt out of having your data used for training at any time." — [What is ChatGPT Go](https://help.openai.com/en/articles/11989085-what-is-chatgpt-go) (updated 2026-12-09).
- **Voice:** "Voice mode has a separate control for sharing data for model training." — [Data controls](https://help.openai.com/en/articles/7730893-data-controls-in-chatgpt) (2026-12-08).
- **Trusted Access (Daybreak):** "Daybreak Blue has a separate model improvement setting … It is on by default". For that program: "we may use interactions flagged by our safety classifiers to improve system- and model-level safeguards, including when the setting is off." The sentence sits in the Daybreak section, so its scope looks limited to Daybreak — [Data controls](https://help.openai.com/en/articles/7730893-data-controls-in-chatgpt) (2026-12-08).
- **Terms:** "Opt out. If you do not want us to use your Content to train our models, you can opt out by following the instructions in this article." — [Terms of Use](https://openai.com/policies/terms-of-use/) (Effective January 1, 2026).

**Feedback overrides the opt-out**
- "Even if you have opted out of training, you can still choose to provide feedback … If you choose to provide feedback, the entire conversation associated with that feedback may be used to train our models." — [How your data is used](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance) (2026-12-04).

**Temporary Chat**
- While a chat stays temporary, it does not appear in history, does not create or update memories, is "not used to improve OpenAI models", and "may be retained for up to 30 days for safety purposes" — [Data controls](https://help.openai.com/en/articles/7730893-data-controls-in-chatgpt) (2026-12-08).
- "OpenAI may keep a copy of a temporary chat for up to 30 days for safety purposes." "If you save it, your model-improvement setting applies." — [Temporary chat in ChatGPT](https://help.openai.com/en/articles/8914046-temporary-chat-in-chatgpt) (updated 2026-12-01).
- "Temporary Chats will not show ads." — [Ads and privacy controls](https://help.openai.com/en/articles/20001047-ads-and-privacy-controls-in-chatgpt) (updated 2026-12-10).

**Retention and deletion: 30 days, with exceptions**
- A deleted chat: "OpenAI schedules it for permanent deletion from its systems within 30 days, unless it was already de-identified and disassociated from your account or OpenAI must retain it longer for security or legal obligations." — [Deleting and archiving chats](https://help.openai.com/en/articles/8809935-deleting-and-archiving-chats-in-chatgpt) (updated 2026-12-06).
- Privacy policy: "Once you choose to delete Personal Data, we will remove it from our systems within 30 days unless we need to retain it for longer as described below, or it has already been de-identified and disassociated from your account when you allow us to use your Content to improve our models". Banned content may be kept, and legal holds last "for the duration of the relevant legal or regulatory obligation". — [Privacy Policy](https://openai.com/policies/privacy-policy/) (Updated: September 10, 2026).
- Account deletion: "we will delete your data within 30 days, except we may retain a limited set of data for longer where required or permitted by law." — [Deleting your ChatGPT account](https://help.openai.com/en/articles/6378407-deleting-your-chatgpt-account) (updated 2026-12-10).
- **Note for copy:** chat data already used for training (de-identified) is not removed by deletion. Turning off training "does not delete or hide saved chats".

**Human review (consumer)**
- 26 Aug 2025: "When we detect users who are planning to harm others, we route their conversations to specialized pipelines where they are reviewed by a small team trained on our usage policies … If human reviewers determine that a case involves an imminent threat of serious physical harm to others, we may refer it to law enforcement. We are currently not referring self-harm cases to law enforcement". — [Helping people when they need it most](https://openai.com/index/helping-people-when-they-need-it-most/) (August 26, 2025).
- 28 Apr 2026: "When an account or conversation is flagged, it is assessed in context by trained personnel." "When conversations indicate an imminent and credible risk of harm to others, we notify law enforcement." — [Our commitment to community safety](https://openai.com/index/our-commitment-to-community-safety/) (April 28, 2026).
- Roadmap, 12 Nov 2025: "client-side encryption for your messages with ChatGPT" and "fully automated systems to detect safety issues"; "Only serious misuse and critical risks … may ever be escalated to a small, highly vetted team of human reviewers." These were stated as "in active development"; I did not find them shipped. — [Fighting the New York Times’ invasion of user privacy](https://openai.com/index/fighting-nyt-user-privacy-invasion/) (November 12, 2025).
- None of the current consumer pages I opened describes human review of training data (for example by contractors).

**Ads (Free and Go, since February 2026): chat content is used to pick ads, and is not shared with advertisers**
- Announced 16 Jan 2026: testing "for logged in adults in the U.S. on the free and Go tiers", with ads "based on your current conversation". — [Our approach to advertising](https://openai.com/index/our-approach-to-advertising-and-expanding-access/) (January 16, 2026).
- Source for every point below: [Ads and privacy controls in ChatGPT](https://help.openai.com/en/articles/20001047-ads-and-privacy-controls-in-chatgpt) (updated 2026-12-10).
  - **Who sees ads:** "Ad testing started in the United States on February 9, 2026." "Plus, Pro, Business, Enterprise, and Edu accounts will not have ads."
  - **What the ad system uses:** "the context and intent of your current conversation … and, when ads personalization is enabled, select signals from your broader ChatGPT experience."
  - **With personalization on:** "If you have Personalized Ads enabled, starting in February 2026 this can also include: … Past chats and memory".
  - **With personalization off:** "you will still see ads based on the context of your current chat thread".
  - **What advertisers get:** "We do not share your conversations with ChatGPT with advertisers, and we never sell your data to advertisers."
  - **Ads data deletion:** deleted ads data "is retained for up to 30 days before being removed".
- Privacy policy: "For Free and Go users, to personalize the ads you see on our Services (subject to your settings)". — [Privacy Policy](https://openai.com/policies/privacy-policy/) (Updated: September 10, 2026).

**Codex with a personal ChatGPT account: the ChatGPT training setting applies**
- "When you use Codex with a personal ChatGPT account, your ChatGPT model-training preference applies to your Codex conversations." "Either option is sufficient for ChatGPT conversations and Codex tasks." — [How your data is used](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance) (2026-12-04).
- "When you sign in with ChatGPT, Codex usage follows your ChatGPT workspace permissions, role-based access control (RBAC), and ChatGPT Enterprise retention and residency settings." "With an API key, usage follows your API organization's retention and data-sharing settings instead." — [Codex authentication](https://learn.chatgpt.com/docs/auth) (no page date; fetched 2026-12-11).

**"Sign in with ChatGPT" (SIWC) plan usage in third-party apps: the data terms are not stated**
- Which plans can use it:
  - Help center: "If you have a Go, Plus, Pro, or Business plan, you can also choose to use your ChatGPT plan for AI requests in participating commercial apps". Requests "use the included ChatGPT Work and Codex allowance or applicable credits". — [Using your ChatGPT plan in other apps and sites](https://help.openai.com/en/articles/20001542-using-your-chatgpt-plan-in-other-apps-and-sites) (updated 2026-12-10).
  - Developer docs: "Sign in with ChatGPT is currently available to selected commercial partners through a limited trial. ChatGPT plan usage is available to all open-source partners and selected private clients." — [SIWC quickstart](https://developers.openai.com/siwc/quickstart) (no page date; fetched 2026-12-11).
- What the app gets:
  - Help center: "Using your ChatGPT plan does not by itself give the app or site access to your ChatGPT conversations or memories, and it does not share an OpenAI API key." — [Using your ChatGPT plan in other apps](https://help.openai.com/en/articles/20001542-using-your-chatgpt-plan-in-other-apps-and-sites) (2026-12-10).
  - Developer docs: "This does not grant access to their ChatGPT conversations or other account context." — [SIWC plan usage overview](https://developers.openai.com/siwc/token-sharing-open-source) (no page date; fetched 2026-12-11).
- How requests are made: "Set `store: false` and `stream: true`" on Responses API calls to `https://api.openai.com/v1`. — [SIWC preview limitations](https://developers.openai.com/siwc/token-sharing-open-source/preview-limitations) (no page date; fetched 2026-12-11).
- **Gap:** neither the full SIWC docs export (`/siwc/llms-full.txt`) nor the help article says whether ChatGPT data controls or the "Improve the model for everyone" setting govern these requests, or whether the API terms do. A grep for "train", "data control", "Terms of Use" and "privacy" in the full export found nothing on this. The Terms of Use and Privacy Policy do not mention SIWC either.
- **Inference (not stated by OpenAI):** the usage counts against the personal ChatGPT plan, and the Codex rule ties ChatGPT sign-in to ChatGPT data settings. The consumer setting probably applies, but OpenAI does not say so.

**Consumer competing-models clause**
- Under "What you cannot do": "Use Output to develop models that compete with OpenAI." — [Terms of Use](https://openai.com/policies/terms-of-use/) (Effective January 1, 2026). The Rest-of-World terms carry the same line: [row-terms-of-use](https://openai.com/policies/row-terms-of-use/) (Effective January 1, 2026).

### O2. Business plans (ChatGPT Business, formerly Team; Enterprise; Edu; Healthcare; Teachers)

- **Rename:** "ChatGPT Team was renamed to ChatGPT Business on August 29, 2025." — [ChatGPT Business overview](https://help.openai.com/en/articles/8792828-chatgpt-business-overview) (updated 2026-12-10).
- **No training by default:**
  - "By default, we do not use your business data for training our models. If you have explicitly opted in to share your data with us (for example, through our opt-in feedback mechanisms) to improve our services, then we may use the shared data to train our models." — [Enterprise privacy](https://openai.com/enterprise-privacy/) (Updated: January 8, 2026).
  - "OpenAI won’t train on your workspace’s data." — [ChatGPT Business overview](https://help.openai.com/en/articles/8792828-chatgpt-business-overview) (2026-12-10).
- **Thumbs feedback does not unlock training on business plans:** "response feedback (submitting thumbs up or thumbs down) does not permit training on the associated conversation." — [How your data is used](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance) (2026-12-04).
- **Retention:**
  - Enterprise, Edu and Healthcare: "Your workspace admins control how long your data is retained. Any deleted conversations are removed from our systems within 30 days, unless we are legally required to retain them."
  - Business: "Any deleted or unsaved conversations are removed from our systems within 30 days, unless longer retention is required by law, or is reasonably necessary to protect our services or any third party from harm."
  - Source: [Enterprise privacy](https://openai.com/enterprise-privacy/) (January 8, 2026).
- **Human access:**
  - Enterprise, Edu and Healthcare: "Authorized OpenAI employees will only ever access your conversations for the purposes of resolving incidents, recovering end user conversations with your explicit permission, or where required by applicable law."
  - Business: access is limited to "(1) authorized employees that require access for engineering support, investigating potential platform abuse, and legal compliance and (2) specialized third-party contractors who are bound by confidentiality and security obligations, solely to review for abuse and misuse."
  - Source: [Enterprise privacy](https://openai.com/enterprise-privacy/) (January 8, 2026).
- **Automated classification of all business data:** "We may run any business data submitted to OpenAI’s services through automated content classifiers and safety tools, including to better understand how our services are used. The classifications created are metadata about the business data but do not contain any of the business data itself." — [Enterprise privacy](https://openai.com/enterprise-privacy/) (January 8, 2026).
- **ZDR is not self-serve:** "If you need … Zero Data Retention, BAAs, or other sales-led options, use a contracted offering instead of self-serve ChatGPT Business." — [ChatGPT Business overview](https://help.openai.com/en/articles/8792828-chatgpt-business-overview) (2026-12-10).
- **No ads on business plans:** "Plus, Pro, Business, Enterprise, and Edu accounts will not have ads." — [Ads and privacy controls](https://help.openai.com/en/articles/20001047-ads-and-privacy-controls-in-chatgpt) (2026-12-10).

### O3. API

**Training**
- "Your data is your data. As of March 1, 2023, data sent to the OpenAI API is not used to train or improve OpenAI models (unless you explicitly opt in to share data with us)." The per-endpoint table lists "Data used for training: No" for every endpoint. — [Data controls in the OpenAI platform](https://developers.openai.com/api/docs/guides/your-data) (no page date; fetched 2026-12-11).
- **New carve-out (help center, added around 23 Nov 2026):**
  - "For a limited subset of API customers who do not have modified retention enabled and are not managed by our sales team, we may use API content to train safety classifiers and conduct safety evaluations that help detect and prevent abuse. This use is separate from foundation model training and does not require an opt-in to model training." — [How your data is used](https://help.openai.com/en/articles/5722486-how-your-data-is-used-to-improve-model-performance) (updated 2026-12-04).
  - The same point, shorter: "By default, API inputs and outputs are not used to train our foundation models. Separately, we may use API content from a limited subset of API customers for safety-classifier training and safety evaluations." — [Data controls in ChatGPT](https://help.openai.com/en/articles/7730893-data-controls-in-chatgpt) (2026-12-08).
  - **Dating:** Wayback copies of article 5722486 show the sentence absent in the version updated 2026-11-21 (captured 2026-11-23) and present in the version updated 2026-11-23 (captured 2026-11-27 and later).
  - **Not reflected elsewhere:** the [Enterprise privacy page](https://openai.com/enterprise-privacy/) (January 8, 2026) and the API data-controls page do not contain this carve-out.
- **Business terms:** "OpenAI will only use Customer Content as necessary to provide Customer with the Services, comply with applicable law, enforce the OpenAI Policies, and prevent abuse. OpenAI will not use Customer Content to develop or improve the Services, unless Customer explicitly agrees to such use." Scope: "This OpenAI Services Agreement only applies to use of OpenAI’s APIs, ChatGPT Enterprise, ChatGPT Business, ChatGPT for Clinicians, and other services for customers who are businesses and developers". — [OpenAI Services Agreement](https://openai.com/policies/services-agreement/) §4.2 (Updated: December 1, 2025; Effective: January 1, 2026).

**Retention: abuse-monitoring logs, 30 days**
- "Abuse monitoring logs may contain certain customer content, such as prompts and responses, as well as metadata derived from that customer content, such as classifier outputs. By default, abuse monitoring logs are generated for all API feature usage and retained for up to 30 days, unless longer retention is required by law, or is reasonably necessary to protect our services or any third party from harm." — [API data controls](https://developers.openai.com/api/docs/guides/your-data) (fetched 2026-12-11).
- Same figure in policy form: "OpenAI may securely retain API inputs and outputs for up to 30 days to provide the services and to identify abuse." — [Enterprise privacy](https://openai.com/enterprise-privacy/) (January 8, 2026).
- **Application state is separate.** Responses API: "30 day Application State retention period by default". Conversations, ChatKit threads, files and vector stores: "Until deleted". — [API data controls](https://developers.openai.com/api/docs/guides/your-data) (fetched 2026-12-11).
- **Who can view stored API data:** "(1) authorized employees that require access for engineering support, investigating potential platform abuse, and legal compliance and (2) specialized third-party contractors who are bound by confidentiality and security obligations, solely to review for abuse and misuse." — [Enterprise privacy](https://openai.com/enterprise-privacy/) (January 8, 2026).

**Zero Data Retention (ZDR) and Modified Abuse Monitoring (MAM): by approval, with exceptions**
- **Approval:** "Currently, these controls are subject to prior approval by OpenAI and acceptance of additional requirements."
- **MAM:** excludes customer content "(other than image and file inputs in rare cases …) from abuse monitoring logs across all API endpoints".
- **ZDR:** additionally forces `store` to false. Ineligible endpoints "may still store application state, even if Zero Data Retention is enabled". Ineligible: `/v1/conversations`, `/v1/chatkit/threads`, `/v1/agents`, `/v1/assistants`, `/v1/threads`, `/v1/vector_stores`, `/v1/files`, `/v1/fine_tuning/jobs`, `/v1/evals`, `/v1/batches`, `/v1/audio/voices`.
- **CSAM:** "If the classifier detects potential CSAM content, the image will be retained for manual review, even if Zero Data Retention, Modified Abuse Monitoring, or Private Retention with PSP is enabled."
- **"Safety Retention":** "we reserve the right to make models ineligible for Zero Data Retention or Modified Abuse Monitoring for specific customers if reasonably necessary to investigate or prevent severe risk activity … we may retain and human review customer content when using these models that our classifiers detect as potentially violating our Usage Policies".
- **"Private Retention with Private Safety Processing (fka Eyes Off)":** OpenAI may make models ineligible for ZDR/MAM "for specific customers, as notified in advance … customer content will be retained in encrypted abuse monitoring logs in OpenAI-managed infrastructure, but such content will be excluded from human review unless required by applicable law."
- Source for all of the above: [API data controls](https://developers.openai.com/api/docs/guides/your-data) (fetched 2026-12-11).

**Private Safety Processing (PSP), "Private Intelligence" and "Private Inference"**
- **19 Aug 2026 announcement:**
  - "Today, we’re previewing Private Safety Processing, which is designed to identify patterns across related interactions without giving OpenAI personnel access to the underlying content."
  - "Some recent frontier-model deployments have required customers to allow their AI provider to retain sensitive content for safety monitoring."
  - Footnote: "Images flagged for potential CSAM will continue to be retained for manual review and reporting purposes, even in Zero Data Retention deployments".
  - Rollout: "Update on September 22, 2026: We are rolling out Private Safety Processing to API customers, with access expanding in phases."
  - Source: [Offering Zero Data Retention for frontier models](https://openai.com/index/offering-zero-data-retention-for-frontier-models/) (August 19, 2026; update dated September 22, 2026).
- **PSP guide:** source for all points: [ZDR with Private Safety Processing](https://developers.openai.com/api/docs/guides/private-safety-processing) (no page date; fetched 2026-12-11).
  - What it is: ZDR with PSP "enables offline, automated safety review without OpenAI retaining customer prompts or responses".
  - What gets stored: a sampled or classifier-referred interaction is encrypted and written to customer storage. "OpenAI keeps an index with operational metadata and a storage reference, not a copy of the content." Records are kept "with a TTL of 30 days".
  - Decryption: "Encrypted customer content is decrypted in an approved, hardware-attested safety runtime that disables human access."
  - Training: "Customer content cannot be used to train models".
  - Which models require it: GPT-6 Cyber (`gpt-6-cyber`), for projects with ZDR or MAM.
- **"Private Intelligence" product page:** source for both points: [OpenAI Private Intelligence](https://openai.com/business/private-intelligence/) (no page date; fetched 2026-12-11).
  - It groups "Zero Data Retention" ("available for eligible API workflows, means we don’t retain your prompts or model responses after processing") with "Private Inference (Alpha)": "Private Inference combines confidential computing with strict controls designed to protect your prompts and responses while the model processes them."
  - The diagram labels Private Inference "API Preview". The page names no hardware and gives no attestation details.
- **DevDay, 29 Sep 2026:** "The announcement, unveiled at OpenAI's DevDay 2026"; it "encompasses Zero Data Retention with Private Safety Processing … [and] a preview of a second technology called Private Inference". — [VentureBeat, 29 Sep 2026](https://venturebeat.com/security/openais-new-private-intelligence-targets-a-growing-enterprise-concern-who-can-see-your-ai-data/) (press, via fetch tool).
- **25 Nov 2026:** Sam Altman, reported: "We’re now testing Private Inference, our latest offering as part of OpenAI Private Intelligence … with a small group of customers." — [Sulat, 26 Nov 2026](https://news.sulat.com/2026/11/26/openai-private-inference/) (press, via fetch tool; the X post itself was not opened).

**API competing-models clause**
- Services Agreement §3.3: Customer will not "(e) except for a Permitted Exception, use Output to develop artificial intelligence models that compete with OpenAI’s products and services".
- "Permitted Exception" is defined as using Output to "(a) develop artificial intelligence models primarily intended to categorize, classify, or organize data (e.g., embeddings or classifiers), if these models are not distributed or made commercially available to third parties; and (b) fine tune or customize models provided as part of OpenAI’s fine-tuning or other Services".
- Source: [OpenAI Services Agreement](https://openai.com/policies/services-agreement/) (Updated: December 1, 2025; Effective: January 1, 2026).

### O4. Legal holds: NYT v. OpenAI (In re OpenAI Copyright Infringement Litigation, S.D.N.Y. 25-md-3143)

- **13 May 2025 preservation order:** "OpenAI is NOW DIRECTED to preserve and segregate all output log data that would otherwise be deleted on a going forward basis until further order of the Court … whether such data might be deleted at a user’s request or because of “numerous privacy laws and regulations”". The order is Document 551 in 23-cv-11195, filed 05/13/25; the later stipulation calls it "the order entered at ECF 33". — [Order, 13 May 2025 (Duane Morris-hosted copy)](https://blogs.duanemorris.com/classactiondefense/wp-content/uploads/sites/56/2025/10/In-re-OpenAI-Inc.-Copyright-Infringement-Litig.-5.13.25-Order-ECF-No.-551.pdf).
- **Who it covered, per OpenAI:** "Yes, if you have a ChatGPT Free, Plus, Pro, and Team subscription or if you use the OpenAI API (without a Zero Data Retention agreement). This does not impact ChatGPT Enterprise or ChatGPT Edu customers." — [How we’re responding to The New York Times’ data demands](https://openai.com/index/response-to-nyt-data-demands/) (June 5, 2025).
- **End of the ongoing duty (stipulation filed 9 Oct 2025):**
  - "OpenAI’s ongoing obligation to “preserve and segregate all output log data that would otherwise be deleted on a going forward basis” is terminated as of September 26, 2025."
  - Data already preserved is kept, "except for output log data corresponding to user requests originating from within the European Economic Area, Switzerland, or the United Kingdom".
  - Going-forward preservation continues for accounts tied to listed domains (Appendix A).
  - Source: [Stipulation and Order, Doc. 922, filed 10/09/25](https://blogs.duanemorris.com/classactiondefense/wp-content/uploads/sites/56/2025/10/In-re-Open-AI-Inc.-Copyright-Infringement-Litig.-10.9.25-Order-ECF-No.-992.pdf). The file name says "992", but the document header reads "Document 922".
  - OpenAI's update of 22 Oct 2025: "Our obligations under the earlier order ended on September 26, 2025 … we will securely store limited historical April–September 2025 user data." — [OpenAI, same page](https://openai.com/index/response-to-nyt-data-demands/).
- **2026 discovery orders over user logs:**
  - **5 Jan 2026:** "OpenAI's objections (Dkt. Nos. 840 and 934) to Magistrate Judge Wang's discovery orders dated November 7, 2025 (Dkt. No. 734), and December 5, 2025 (Dkt. No. 910), are denied and the orders are affirmed." Those orders require production of "the entire de-identified 20 million log sample". The order also says: "In the ordinary course of its business, OpenAI has retained tens of billions of such logs." — [Order, Doc. 1021, filed 01/05/26 (CourtListener RECAP)](https://storage.courtlistener.com/recap/gov.uscourts.nysd.640396/gov.uscourts.nysd.640396.1021.0.pdf).
  - What the sample is, per OpenAI: "The 20 million user conversations were randomly sampled from Dec. 2022 to Nov. 2024." Business, Enterprise, Edu and API customers were not affected. — [OpenAI, 12 Nov 2025](https://openai.com/index/fighting-nyt-user-privacy-invasion/).
  - **10 Mar 2026:** Judge Wang "instructed OpenAI to produce 88 million output logs that were generated before" OpenAI "implemented a filter to block regurgitation", and "held off on deciding the plaintiffs’ request for sanctions". — [Bloomberg Law, 10 Mar 2026](https://news.bloomberglaw.com/ip-law/new-york-times-wins-bid-for-openai-presidents-diary-in-ip-suit) (press, via fetch tool). A blog quoting the order: "is ordered to produce the reservoirs of 78 million and 10 million logs". — [ChatGPT Is Eating the World, 10 Mar 2026](https://chatgptiseatingtheworld.com/2026/03/10/court-orders-openai-to-turn-over-greg-brockmans-journal-to-plaintiffs-in-mdl-copyright-suit-plus-oai-employee-vinnie-monaco-was-unprepared-for-deposition-re-project-giraffe-guardrails/) (secondary, via fetch tool). The order PDF was not opened.
  - **Sanctions dispute:** OpenAI said it followed preservation orders "to the letter". — [Bloomberg Law, 14 Aug 2026](https://news.bloomberglaw.com/ip-law/openai-says-ny-times-seeks-sanctions-due-to-lack-of-evidence) (press, via fetch tool). No ruling was found.

---

## Anthropic

### A1. Consumer plans (Free, Pro, Max, Ultra), including Claude Code signed in with those accounts

**Training: a user choice since 28 Aug 2025; flagged chats and feedback are used regardless**
- **28 Aug 2025 announcement:** source for all points: [Updates to Consumer Terms and Privacy Policy](https://www.anthropic.com/news/updates-to-our-consumer-terms) (published Aug 28, 2025; modified 2026-10-14).
  - "We will train new models using data from Free, Pro, and Max accounts when this setting is on (including when you use Claude Code from these accounts)."
  - It does not apply to "services under our Commercial Terms, including Claude for Work, Claude for Government, Claude for Education, or API use, including via third parties such as Amazon Bedrock and Google Cloud’s Vertex AI."
  - New users choose during signup; existing users saw a pop-up.
- **Deadline: 28 Sep 2025 at launch, moved to 8 Oct 2025.**
  - The current page says "you have until October 8, 2025 to accept the updated Consumer Terms and make your decision. … After October 8, you’ll need to make your selection on the model training setting in order to continue using Claude."
  - Wayback captures of that page on 2025-08-28 (16:20 UTC), 2025-09-18 and 2025-09-26 read "you have until September 28, 2025". Captures from 2025-09-30 onward read October 8.
  - The privacy-center change log confirms the move: "updating the effective date of the previous changes to the Privacy Policy from September 28 to October 8". — [Updates to our Privacy Policy](https://privacy.claude.com/en/articles/10301952-updates-to-our-privacy-policy) (updated 2026-12-10).
- **Default state of the toggle (press):** existing users got a pop-up with "a prominent black "Accept" button with a much tinier toggle switch for training permissions below in smaller print — and automatically set to "On."" — [TechCrunch, 28 Aug 2025](https://www.techcrunch.com/2025/08/28/anthropic-users-face-a-new-choice-opt-out-or-share-your-data-for-ai-training/) (press, via fetch tool). Anthropic's own post does not state the default.
- **Current consumer terms:** "We may use Materials … including training our models, unless you opt out of training through your account settings. Even if you opt out, we will use Materials for model training when: (1) you provide Feedback to us regarding any Materials, or (2) your Materials are flagged for safety review to improve our ability to detect harmful content, enforce our policies, or advance our safety research." — [Consumer Terms](https://www.anthropic.com/legal/consumer-terms) (Effective Oct 8, 2025).
- **Privacy policy, current:** the same carve-outs, plus "We may use automated systems, including AI models, to review activity across your conversations and account for potential harm." — [Privacy Policy](https://www.anthropic.com/legal/privacy) (Effective Dec 10, 2026).
- **Setting name today:** "Under Help Improve our AI models, click the button to toggle it off/on". "If our safety classifiers flag your conversations, they may still be used to improve our internal trust and safety models". — [How do I change my model improvement privacy settings?](https://privacy.claude.com/en/articles/12109829-how-do-i-change-my-model-improvement-privacy-settings) (updated 2026-08-03).
- **Plans today:** "Consumer users (Free, Pro, Max, and Ultra plans): … We will train new models using data from Free, Pro, Max, and Ultra accounts when this setting is on (including when you use Claude Code from these accounts)." — [Claude Code: Data usage](https://code.claude.com/docs/en/data-usage) (no page date; fetched 2026-12-11).
- **Scope of training data:** "the entire related conversation, along with any content, custom styles or conversation preferences, as well as data collected when using Claude for Chrome. It does not include raw content from connectors (e.g. Google Drive), including remote and local MCP servers". — [Is my data used for model training? (consumer)](https://privacy.claude.com/en/articles/10023580-is-my-data-used-for-model-training) (updated 2026-03-16).

**Retention: 5 years if training is on, 30 days if off; flagged content 2 years; feedback 5 years**
- **At the change (Aug 2025):** "We are also extending data retention to five years, if you allow us to use your data for model training. … If you do not choose to provide your data for model training, you’ll continue with our existing 30-day data retention period." The five-year period also applies to feedback. — [Anthropic, 28 Aug 2025](https://www.anthropic.com/news/updates-to-our-consumer-terms).
- **Current consumer retention page:** source for all points: [How long do you store my data?](https://privacy.claude.com/en/articles/10023548-how-long-do-you-store-my-data) (updated 2026-07-01).
  - Deleted chats are "Deleted from our back-end storage systems within 30 days".
  - With training on: "we may retain your data in a de-identified format for up to 5 years in our model training pipelines. This retention period only applies to new or resumed chats after the model training setting has been enabled."
  - Turning training off later: "Your data will still be included in model training runs that are already in progress, or in models that have been trained."
  - Flagged chats: "We retain inputs and outputs for up to 2 years and trust and safety classification scores for up to 7 years if your chat or session is flagged by our automated trust and safety systems as violating our Usage Policy."
  - Feedback: "we retain data associated with that submission for 5 years."
- **Claude Code page:** "Users who allow data use for model improvement: 5-year retention period"; "Users who don't allow data use for model improvement: 30-day retention period". Transcripts sent via `/feedback`, `/bug` or `/share` "are retained for 5 years". — [Claude Code: Data usage](https://code.claude.com/docs/en/data-usage) (fetched 2026-12-11).
- **Feedback (thumbs):** "we will store the entire related conversation … in our secured back-end for up to 5 years. … We de-link your feedback from your user ID". — [Is my data used for model training? (consumer)](https://privacy.claude.com/en/articles/10023580-is-my-data-used-for-model-training) (2026-03-16).

**Incognito chats**
- "Your Incognito chats are not used to improve Claude, even if you have enabled Model Improvement in your Privacy Settings." — [Is my data used for model training? (consumer)](https://privacy.claude.com/en/articles/10023580-is-my-data-used-for-model-training) (2026-03-16).
- Source for the points below: [Use incognito chats](https://support.claude.com/en/articles/12260368-use-incognito-chats) (updated 2026-12-01).
  - Availability: "Incognito chats are available to all Claude users (Free, Pro, Max, Ultra, Team, and Enterprise plans)."
  - Retention: "they are retained for either 30 days (default), or longer in accordance with your organization's custom data retention setting (available for Enterprise plans)".
  - Team and Enterprise: incognito chats "are included in organizational data exports available to account Owners" and "in the Compliance API".

**Human review (consumer)**
- "By default, Anthropic employees cannot access your conversations unless: You explicitly consent to share your data with us as a part of giving us feedback … [or] Review is needed to enforce our Usage Policy. In such cases … only designated members of our Trust & Safety team may access this data on a need-to-know basis". — [How does Anthropic protect the personal data of Claude users?](https://privacy.claude.com/en/articles/10458704-how-does-anthropic-protect-the-personal-data-of-claude-users) (updated 2026-03-16).

**Ads:** "Claude remains ad-free". — [Updates to our Privacy Policy, 8 Jul 2026 entry](https://privacy.claude.com/en/articles/10301952-updates-to-our-privacy-policy) (updated 2026-12-10).

**Consumer competing-products clause:** you may not use the Services "To develop any products or services that compete with our Services, including to develop or train any artificial intelligence or machine learning algorithms or models or resell the Services." — [Consumer Terms](https://www.anthropic.com/legal/consumer-terms) (Effective Oct 8, 2025).

### A2. Commercial terms (Team, Enterprise, Claude Gov, Education, API, Claude Code under commercial terms)

- **Terms:** "Anthropic may not train models on Customer Content from Services." — [Commercial Terms](https://www.anthropic.com/legal/commercial-terms) (Effective Jun 17, 2025).
- **Privacy center:** "By default, we will not use your inputs or outputs from our commercial products (e.g. Claude for Work, Anthropic API, Claude Gov, etc.) to train our models. If you explicitly report feedback or bugs to us (e.g. via our thumbs up/down feedback button), or otherwise choose to allow us to use your data, then we may use your chats and coding sessions to train our models." Team and Enterprise owners can turn off the thumbs ("Rate chats"). — [Is my data used for model training? (commercial)](https://privacy.claude.com/en/articles/7996868-is-my-data-used-for-model-training) (updated 2026-08-18).
- **Difference from OpenAI:** on Anthropic commercial plans, thumbs feedback can lead to training. OpenAI says thumbs on Business, Enterprise and Edu do not permit training.
- **Claude Code under commercial terms:** "Anthropic does not train generative models using code or prompts sent to Claude Code under commercial terms, unless the customer has chosen to provide their data to us for model improvement (for example, the Developer Partner Program)." Retention: "Commercial users (Team, Enterprise, and API): Standard: 30-day retention period". Local transcripts are kept "in plaintext under `~/.claude/projects/` for 30 days by default". — [Claude Code: Data usage](https://code.claude.com/docs/en/data-usage) (fetched 2026-12-11).
- **Retention:** source for all points: [How long do you store my organization’s data?](https://privacy.claude.com/en/articles/7996866-how-long-do-you-store-my-organization-s-data) (updated 2026-07-01).
  - Team and Enterprise apps keep chats "in the product". Deleted chats are "Deleted from our back-end storage systems within 30 days".
  - "Incognito chats are automatically deleted within 30 days unless flagged as a Usage Policy violation."
  - Flagged chats: "up to 2 years" for inputs and outputs, and "up to 7 years" for classification scores. Feedback: 5 years.
  - "If permitted in your contract with us, we may anonymize your organization’s data for research or statistical purposes, in which case we may retain this information for longer."
- **Commercial competing-product clause (D.4, Use Restrictions):** "Customer may not and must not attempt to (a) access the Services to build a competing product or service, including to train competing AI models or resell the Services except as expressly approved by Anthropic; (b) reverse engineer or duplicate the Services; or (c) support any third party’s attempt at any of the conduct restricted in this sentence." — [Commercial Terms](https://www.anthropic.com/legal/commercial-terms) (Effective Jun 17, 2025).

### A3. API retention, ZDR, Covered Models, EFS and human review

**Default API retention: 30 days, with a conflicting docs statement**
- **Privacy center:** "For Anthropic API users, we automatically delete inputs and outputs on our backend within 30 days of receipt or generation, except: … When you use a service with longer retention under your control (e.g. Files API) … When you and we have agreed otherwise (e.g. zero data retention agreement) … If we need to retain them for longer to enforce our Usage Policy (UP) … In compliance with the law". — [Privacy center](https://privacy.claude.com/en/articles/7996866-how-long-do-you-store-my-organization-s-data) (2026-07-01).
- **Conflict:** the API docs say "Conversation content (your prompts and Claude’s outputs) is not retained by default; the exception is Covered Models, which require 30-day retention." — [API and data retention](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention) (no page date; fetched 2026-12-11). The two Anthropic sources disagree on the default for non-covered models.
- **The "7 days from Sept 2025" claim: not supported by Anthropic's pages.**
  - Wayback captures of the commercial retention article read "within 30 days of receipt or generation" on 2025-08-30, 2025-09-14, 2025-09-17, 2025-10-22, 2026-01-26, 2026-04-20, 2026-06-08 and 2026-07-03. No capture contains "7 day".
  - The API release notes, which go back to May 2024, record no change in API log retention.
  - The 7-day figure appears only in third-party blogs (search summary, not opened). The one blog I opened (anarlog.so, formerly char.com, dated 17 Sep 2026) now states 30 days.
- **API deletion:** "For paid API customers, we do not support ad hoc deletion. … We do not use API data for training (unless you have an agreement with us that states otherwise)." — [Can you delete data that I sent via API?](https://privacy.claude.com/en/articles/7996875-can-you-delete-data-that-i-sent-via-api) (updated 2026-03-16).

**Legacy ZDR**
- Source for the points below: [API and data retention](https://platform.claude.com/docs/en/manage-claude/api-and-data-retention) (fetched 2026-12-11).
  - "Under a Legacy ZDR arrangement, Anthropic does not store customer prompts or responses at rest after the API response is returned. To request ZDR for your organization, contact the Anthropic sales team."
  - Not covered: the Console, Managed Agents, consumer plans, and the Team and Enterprise product interfaces (Claude Code on Enterprise has its own ZDR). The Covered Models are also excluded: they "require 30-day data retention and are not available under Legacy ZDR unless expressly authorized by Anthropic".
  - Flagged content: "Even with ZDR or HIPAA arrangements in place, Anthropic may retain data where required by law or where it has been flagged by Anthropic’s automated trust and safety systems. As a result, if a chat or session is flagged, Anthropic may retain inputs and outputs for up to 2 years."
- "Under these arrangements, Anthropic still retains User Safety classifier results in order to enforce our Usage Policy." — [ZDR: what products does it apply to?](https://privacy.claude.com/en/articles/8956058-i-have-a-zero-data-retention-agreement-with-anthropic-what-products-does-it-apply-to) (updated 2026-10-15).

**Covered Models: 30-day retention even for ZDR customers, effective 9 Jun 2026**
- **Privacy-center article:** source for all points: [Data retention practices for Covered Models](https://privacy.claude.com/en/articles/15425996-data-retention-practices-for-covered-models) (updated 2026-12-10).
  - Rule: "Prompts submitted to, and outputs generated by, covered models are retained for 30 days to support our safety work, on every platform where these models are offered."
  - Which models: "This applies to Mythos-class models and future models with similar capabilities that we designate as covered models."
  - Start date: "This policy, described below, went into effect on June 9, 2026."
  - Who it affects: organizations with "legacy zero data retention (ZDR) in Claude Console, use Claude Code with ZDR in Claude Enterprise, or access Claude through AWS Bedrock, Google Cloud Agent Platform, or Microsoft Foundry with ZDR". Consumer plans "are unaffected by this update, since we already retain inputs and outputs on these surfaces."
  - Human access: "By default, no Anthropic personnel can read your retained conversations. Human review can occur only through a controlled access path … Every instance of access is recorded in a tamper-proof log that reviewers cannot suppress or modify."
  - Why: "Some attacks only become visible across multiple requests."
- **First version:** the earliest Wayback capture (2026-06-09, page dated 2026-06-09T17:51Z) was titled for "Mythos-class models". It read "goes into effect on June 9, 2026" and gave the purpose as "for trust and safety purposes".
- **Designated models and dates:** Claude Fable 5 and Claude Mythos 5 on June 9, 2026; Fable 5.1 and Mythos 5.1 on August 31, 2026; Fable 5.2 and Mythos 5.2 on November 9, 2026. The rule: "30-day minimum retention by default. Prompts and model completions are retained for at least 30 days and then automatically deleted, unless they are subject to a safety investigation or we are legally required to maintain them." — [Covered Models (support)](https://support.claude.com/en/articles/15425695-covered-models) (updated 2026-12-10).
- **Release notes, June 9, 2026:** "Claude Fable 5 requires 30-day data retention and is not available under zero data retention." — [API release notes](https://platform.claude.com/docs/en/release-notes/overview) (fetched 2026-12-11).
- **Transition offer:** "eligible customers will receive the option to use Legacy ZDR with Fable 5.2, Fable 5.1, and Fable 5 for their own internal business applications. This arrangement is available for a limited time". — [Covered Models (support)](https://support.claude.com/en/articles/15425695-covered-models) (2026-12-10).

**Enterprise Frontier Safeguards (EFS): ZDR-compatible safety monitoring; beta since 23 Nov 2026**
- **Docs:** source for all points: [EFS overview](https://platform.claude.com/docs/en/manage-claude/enterprise-frontier-safeguards/overview) (no page date; fetched 2026-12-11).
  - What it is: "Enterprise Frontier Safeguards (EFS) is Zero Data Retention (ZDR) for eligible organizations that use Claude’s most capable models … Anthropic doesn’t retain your prompts and responses. Sealed Safety Data is written to storage that you own."
  - Who can read the data: "Your team can’t read Sealed Safety Data, even in your own bucket." "Anthropic Human Review is always off, so your own team reviews flagged cases".
  - Limits: it is not HIPAA-eligible. It covers only Messages API requests, not code-execution containers, Files, Batch or Managed Agents.
- **Launch, 23 Nov 2026:** "We’ve launched Enterprise Frontier Safeguards (EFS) in beta on Claude Platform, Claude Platform on AWS, and Claude Models on Google Cloud (Anthropic managed)." — [API release notes](https://platform.claude.com/docs/en/release-notes/overview) (fetched 2026-12-11).
- **Announcement claim:** "Neither Anthropic nor your cloud provider personnel access your inputs and outputs. Only automated safety monitoring can access this data." — [Zero data retention with Enterprise Frontier Safeguards](https://claude.com/resources/articles/zero-data-retention-with-enterprise-frontier-safeguards) (published 2026-11-23).
- **Default human review on commercial API workspaces:** "Anthropic’s automated safety monitoring checks your prompts and responses, and a small, specialized team at Anthropic can review what it finds. This is called Anthropic Human Review, and it’s on by default for new workspaces that use Anthropic-managed storage." The Legacy ZDR row reads "Not on workspaces on Legacy ZDR". — [Human Review and Access Transparency](https://platform.claude.com/docs/en/manage-claude/enterprise-frontier-safeguards/human-review-and-access-transparency) (no page date; fetched 2026-12-11).

### A4. Aggregate analysis of business and API traffic (Economic Index, Clio)

- **Sept 2025 Economic Index:** "we present first-of-its-kind insight on a large fraction of our first-party (1P) API traffic". Footnote: "Data in this section covers 1 million transcripts from August 2025, sampled randomly from a pool of 1P API customers constituting roughly half of our 1P API usage. We continue to manage data according to our privacy and retention policies, and our analysis is consistent with our terms, policies, and contractual agreements. Each record is a prompt-response pair". — [Anthropic Economic Index, September 2025 report](https://www.anthropic.com/research/anthropic-economic-index-september-2025-report) (published 2025-09-15; modified 2026-10-23).
- **Jan 2026 report:** "1M transcripts from our first-party (1P) API traffic (we also refer to this as “enterprise data” since it mostly represents enterprise use). Both samples come from November 13, 2025 to November 20, 2025." — [Anthropic Economic Index, January 2026 report](https://www.anthropic.com/research/anthropic-economic-index-january-2026-report) (published 2026-01-15).
- **Clio:** the article sits in the privacy center's Commercial Customers collection as well as the consumer one.
  - Aggregate use: "When we use Clio for research purposes or to analyze how our products are being used in aggregate, the system: Automatically anonymizes and aggregates information … Provides no access for Anthropic employees to raw user conversations or customer-specific data".
  - Safety use: "we also use a different version of Clio to improve our safety systems. The results from safety-focused Clio runs can be linked back to individual accounts."
  - Source: [How does Clio analyze usage patterns (commercial)](https://privacy.claude.com/en/articles/10812588-how-does-clio-analyze-usage-patterns-while-protecting-user-data) (updated 2026-03-16).
- **For comparison, OpenAI** runs all business data through classifiers "including to better understand how our services are used" (see O2).

---

## Dated timeline, 2025–2026

| Date | Company | Change | Source |
|---|---|---|---|
| 13 May 2025 | OpenAI | Court orders preservation of all output logs "that would otherwise be deleted" (Free, Plus, Pro, Team, non-ZDR API) | ECF 551 (23-cv-11195); OpenAI 5 Jun 2025 post |
| 17 Jun 2025 | Anthropic | Commercial Terms effective ("Anthropic may not train models on Customer Content"; D.4 competing-product ban) | anthropic.com/legal/commercial-terms |
| 26 Aug 2025 | OpenAI | Says conversations about harming others go to human reviewers, with possible police referral | openai.com/index/helping-people-when-they-need-it-most |
| 28 Aug 2025 | Anthropic | Consumer training choice announced; 5-year retention if on, 30 days if off; deadline 28 Sep 2025; toggle shown "On" (press) | anthropic.com/news/updates-to-our-consumer-terms; TechCrunch |
| 29 Aug 2025 | OpenAI | ChatGPT Team renamed ChatGPT Business | help.openai.com 8792828 |
| 15 Sep 2025 | Anthropic | Economic Index uses 1M first-party API transcripts (Aug 2025) | anthropic.com/research/…-september-2025-report |
| 26–30 Sep 2025 | Anthropic | Deadline moved from 28 Sep to 8 Oct 2025 (Wayback) | Wayback captures; privacy-center change log |
| 26 Sep 2025 | OpenAI | Ongoing preservation duty ends (stipulation filed 9 Oct 2025); EEA, Swiss and UK data released; listed domains still preserved | Doc. 922; OpenAI update 22 Oct 2025 |
| 8 Oct 2025 | Anthropic | Consumer Terms effective; training choice required to keep using Claude | anthropic.com/legal/consumer-terms |
| 7 Nov / 2 Dec / 5 Dec 2025 | OpenAI | Magistrate orders production of 20M de-identified consumer logs (Dec 2022–Nov 2024 sample); reconsideration denied | Doc. 1021 recital |
| 12 Nov 2025 | OpenAI | Roadmap names client-side encryption and automated-only safety review | openai.com/index/fighting-nyt-user-privacy-invasion |
| 1 Jan 2026 | OpenAI | Terms of Use and Services Agreement (updated 1 Dec 2025) effective | openai.com/policies |
| 5 Jan 2026 | OpenAI | District judge affirms the 20M-log production | Doc. 1021 |
| 8 Jan 2026 | OpenAI | Enterprise privacy page updated (current version) | openai.com/enterprise-privacy |
| 15 Jan 2026 | Anthropic | Economic Index uses 1M API transcripts (Nov 2025) | anthropic.com/research/…-january-2026-report |
| 16 Jan / 9 Feb 2026 | OpenAI | Ads announced; testing starts in US on Free and Go; ads use the current conversation, and past chats and memory when personalised | openai.com/index/our-approach-to-advertising…; help 20001047 |
| 10 Mar 2026 | OpenAI | Magistrate orders 78M + 10M (88M) pre-filter output logs produced; sanctions deferred (press) | Bloomberg Law |
| 28 Apr 2026 | OpenAI | Community-safety post: trained personnel review flagged chats; law-enforcement notice for imminent risk | openai.com/index/our-commitment-to-community-safety |
| 9 Jun 2026 | Anthropic | Covered Models policy: 30-day retention even for ZDR; Fable 5 and Mythos 5 designated | privacy.claude.com 15425996; release notes |
| 8 Jul 2026 | Anthropic | Consumer privacy policy update (agents and connected apps, verification, studies); "Claude remains ad-free" | privacy.claude.com 10301952 |
| 19 Aug 2026 | OpenAI | Private Safety Processing previewed as the way to keep ZDR on frontier models | openai.com/index/offering-zero-data-retention-for-frontier-models |
| 31 Aug 2026 | Anthropic | Fable 5.1 and Mythos 5.1 designated Covered Models | support.claude.com 15425695 |
| 10 Sep 2026 | OpenAI | Privacy policy updated (current version; ads personalisation for Free and Go) | openai.com/policies/privacy-policy |
| 22 Sep 2026 | OpenAI | PSP rolling out to API customers in phases | same OpenAI post (update) |
| 29 Sep 2026 | OpenAI | DevDay: "Private Intelligence" = ZDR with PSP + Private Inference preview (press) | VentureBeat |
| 9 Nov 2026 | Anthropic | Fable 5.2 and Mythos 5.2 designated Covered Models | support.claude.com 15425695 |
| ~23 Nov 2026 | OpenAI | Help center adds: API content from "a limited subset" of self-serve, non-ZDR/MAM customers may train safety classifiers | help 5722486 (Wayback) |
| 23 Nov 2026 | Anthropic | EFS public beta (ZDR-compatible, customer-owned storage, no Anthropic human review) | release notes; claude.com article |
| 25 Nov 2026 | OpenAI | Altman: testing Private Inference with a small group of customers (press) | Sulat |
| 10 Dec 2026 | Anthropic | Privacy policy update (dictation audio deleted by default; agent actions; safety detail) | privacy.claude.com 10301952 |

---

## Conflicts and caveats worth carrying into copy

1. **OpenAI API "no training" now has an exception for safety classifiers.**
   - The developer docs say API data "is not used to train or improve OpenAI models" and list "Data used for training: No".
   - The help center (since around 23 Nov 2026) says self-serve API customers without modified retention may have content used "to train safety classifiers and conduct safety evaluations".
   - Services Agreement §4.2 allows use to "prevent abuse" but bars use "to develop or improve the Services" without agreement.
   - A safe wording for copy: "not used to train OpenAI's foundation models".
2. **Anthropic API default retention:** the privacy center says deletion "within 30 days", while the API docs say content "is not retained by default" except for Covered Models. Use "up to 30 days" as the safe statement.
3. **"Deleted within 30 days" is not absolute at either lab.**
   - Both labs keep flagged content: Anthropic up to 2 years, plus 7 years for classifier scores. OpenAI keeps banned content and legal holds.
   - Data already used in training stays in trained models.
   - The NYT orders show that a court can override user deletion: from 13 May to 26 Sep 2025, OpenAI preserved deleted consumer chats and non-ZDR API data.
4. **Feedback differs between the labs.** A thumbs rating can put a whole conversation into training at both labs on consumer plans. At Anthropic this also holds on commercial plans, unless an admin turns off "Rate chats". At OpenAI it does not hold on business plans.
5. **Zero retention is never absolute.**
   - OpenAI ZDR still keeps flagged CSAM images, and it can be withdrawn per model via "Safety Retention" or "Private Retention with PSP".
   - Anthropic Legacy ZDR excludes Covered Models and keeps safety classifier results.

## Not verified

- **SIWC training:** whether ChatGPT data controls or the "Improve the model for everyone" setting govern requests that third-party apps make with a person's ChatGPT plan through Sign in with ChatGPT. OpenAI's SIWC docs and help article are silent. Only the Codex rule is documented.
- **Anthropic toggle default:** that the 2025 pop-up toggle defaulted to "On" comes only from press (TechCrunch). Anthropic's post does not say.
- **Anthropic 7-day API retention (Sept 2025):** not found on any Anthropic page or Wayback capture. Evidence points to 30 days throughout.
- **10 Mar 2026 order (78M + 10M logs):** taken from press and a blog; the order PDF was not opened. Also open: the outcome of the July 2026 sanctions motion (search summary, not opened) and any trial date.
- **Private Inference:** hardware, attestation, which models, GA date and price are all unpublished. Altman's 25 Nov 2026 post was seen only via press.
- **Reuters, Aug 2026:** the report that Anthropic would let business customers keep retained data in their own cloud (prior note; search summary, not opened). EFS (23 Nov 2026) appears to be the shipped form of this.
- **OpenAI consumer human review for training:** whether human reviewers or contractors read consumer chats for training is not described on current OpenAI pages.
- **Go default:** OpenAI's Go page says conversations may be used and opt-out is available, but the "enabled by default" sentence names only Free, Plus and Pro.
- **Anthropic Ultra:** the plan's launch date was not researched. Current pages list "Free, Pro, Max, and Ultra".
