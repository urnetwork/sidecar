# What Google, xAI (SpaceXSI), Microsoft/GitHub and Meta do with AI data: consumer vs business vs API, and the 2025–2026 changes

Research date: 11 Dec 2026. Every page was opened on that date unless marked otherwise.

- "Page date" means the page's own "last updated" or "effective" date.
- "Fetched" means the page shows no date, so I give the date I read it.
- "(search summary, not opened)" means I saw the claim only in a search result.
- "(WebFetch reader)" means the page blocked a raw download. I read it through the WebFetch summarizer and asked for verbatim quotes. That wording is very likely exact, but I did not check it byte for byte.
- Raw copies of the pages are kept with the research, outside the repository.

---

## 1. Google

### 1.1 Consumer: Gemini Apps (gemini.google.com and the mobile apps)

**Settings as of Dec 2026.** Google now has three Gemini settings:
- "Gemini History", formerly "Keep Activity", formerly "Gemini Apps Activity".
- Two training checkboxes inside it:
  - "Chat content including text & attachments", on by default.
  - "Audio and Gemini Live videos & screenshares", off by default.

Source: [Gemini Apps Help, "Manage & delete your history in Gemini Apps"](https://support.google.com/gemini/answer/13278892?hl=en) (no page date; fetched 11 Dec 2026):
- "Important: If you're 18 or over, History is on by default."
- "\"Chat content including text & attachments\" is on by default if you are over 18."
- "\"Audio and Gemini Live videos & screenshares\" is off by default"
- "To turn on these settings, you must have History on."
- "Even when History is off, your conversations will be saved with your account for around two months to allow Google to provide the service, process any feedback, and protect Google, its users, and the public."
- "Gemini history older than 18 months is auto-deleted by default. You can turn off auto-delete or change the auto-delete period to 3 or 36 months."

**Training.** Source: [Gemini Apps Privacy Hub](https://support.google.com/gemini/answer/13594961?hl=en). Hub page date 2 Dec 2026; its "Gemini Apps Privacy Notice" section is dated 16 Nov 2026.
- With the chat-content setting on: "Google uses the content of your chats to train generative AI models." This covers prompts, attachments, responses, "Tasks and tool calls", "Info about your location", "Data from apps you connect to Gemini" and "Related product usage data".
- With it off: "Your future chats won't be used to train generative AI models, unless you provide feedback. Future chats will be reviewed and used to improve Google services in other ways, and to protect Google, its users, and the public."
- In the Privacy Notice (16 Nov 2026): "Your Gemini settings don't control processing of your chats to create anonymized data to improve Google services. Even if your settings do not allow generative AI model training on your chat content, Google still uses your chats to respond to you and help protect Google, our users, and the public, including with help from human reviewers."

**Human review and the three-year retention.** Same Privacy Hub (2 Dec 2026):
- "A subset of chats are reviewed by human reviewers (including Google's trained service providers) to help improve Google services."
- "Reviewed chats are retained for up to three years."
- "Chats are disconnected from your account before being sent to service providers. Don't enter confidential information that you wouldn't want a reviewer to see or Google to use to improve our services, including machine-learning technologies."
- After deletion: "Chats reviewed by human reviewers (and related data like your language, device type, location info, or feedback) are not deleted when you delete your history. Instead, they are retained for up to three years."
- Feedback: it is "Reviewed by specially trained teams" and "Retained for up to 3 years ... disconnected from your Google Account."

**Temporary Chats.** Same Privacy Hub (2 Dec 2026):
- "Temporary chats and chats you have when your History setting is off are retained with your account for around two months."
- "Temporary chats are not used to train Google's AI models. If History is off and you don't submit feedback, Google also does not use your future chats to train generative AI models."
- In Aug 2025 the retention was "up to 72 hours" (see the changes below).

**Ads.** Same Privacy Hub (2 Dec 2026):
- "By default, your Gemini Apps chats are not being used to show you ads. If this changes, we will clearly communicate it to you."
- "(Coming soon) ... If you use Personal Intelligence in AI Mode and choose to connect Gemini chats ... This means Gemini chats data may also be used to show you ads." This applies only if the user connects Gemini chats.

**Signed out.** "When you use Gemini Apps while signed out ... The Gemini Apps Privacy Notice does not apply." (Privacy Hub, 2 Dec 2026)

**Changes, 2025–2026 (consumer Gemini)**
- **13 Aug 2025.** Source: [Google blog, "Gemini adds Temporary Chats and new personalization features"](https://blog.google/products/gemini/temporary-chats-privacy-controls/) (page date 13 Aug 2025).
  - Temporary Chats are "kept for up to 72 hours to respond to you and to process any feedback you choose to provide", and won't be used to "train Google's AI models".
  - "In the coming weeks, your \"Gemini Apps Activity\" setting will be renamed \"Keep Activity.\" When this setting is on, a sample of your future uploads will be used to help improve Google services for everyone." Footnote 2: "Applies to uploads submitted starting September 2, 2025."
  - "If your Gemini Apps Activity setting is currently off, your Keep Activity setting will remain off."
  - The audio, video and screen-share control "is off by default".
  - "Personal context" (past chats) "is on by default".
- **16 Nov 2026.** Source: [Google blog, "We're updating controls in the Gemini app."](https://blog.google/innovation-and-ai/products/gemini-app/updated-controls/) (page date 16 Nov 2026).
  - "New settings let you keep your Gemini chat history, while opting out of generative AI model training."
  - It also lengthened retention: "Now, if you turn your new History setting off, future chats will be saved for around two months".
  - "We'll start rolling out these changes globally in the Gemini app in the coming weeks."
- **24 Nov 2026 (press).** Source: [9to5Google](https://9to5google.com/2026/11/24/gemini-history-ai-training/) (updated 24 Nov 2026).
  - "This new setting is now widely rolling out."
  - On the "Chat content including text & attachments" setting: "It's enabled by default."
  - It quotes Google's earlier wording that Keep Activity "controls how long your chats are saved and whether they are used to train generative AI models".

### 1.2 Business: Google Workspace with Gemini; Gemini Enterprise

**Workspace.** Source: [Generative AI in Google Workspace Privacy Hub](https://knowledge.workspace.google.com/admin/generative-ai/generative-ai-in-google-workspace-privacy-hub?hl=en) (page date 10 Dec 2026; it moved from support.google.com/a/answer/15706919).

What it covers: Gemini in Gmail, Docs and the other apps; the Gemini app; "Gemini Notebook (formerly known as NotebookLM)"; and the "Team plan in Gemini for business".

Training and human review:
- "Your content is not human reviewed or otherwise used for Generative AI model training outside your domain without permission."
- "Workspace does not use customer data for training models without customer's prior permission or instruction. This commitment is outlined in the 'Training Restriction' section of the Google Workspace Service Specific Terms."

Retention table:

| Product | Retention |
|---|---|
| Gemini in Workspace (prompts and responses) | "90 days to indefinite, as determined by admins" |
| Gemini app | "Up to 36 months, as determined by admins" |
| Team plan in Gemini for business, included with Workspace | "Indefinite (auto-deletion is off)" |
| Standalone team plan on Google Cloud | "defaults to 60 days" |

- With history off: "When Gemini conversation history is off, new chats are saved in user accounts for up to 72 hours". The consumer figure is now about two months.
- Feedback "is not used to train any of the generative AI models that support Google Workspace Generative AI Services", and "Feedback data may be retained for up to 18 months."
- Search grounding: "any data shared is encrypted and processed ephemerally; these interaction logs are flagged and redacted from any Search logs."

**Gemini Enterprise.** Source: [Gemini Enterprise editions](https://docs.cloud.google.com/gemini/enterprise/docs/editions) (page date 10 Dec 2026). Its comparison table says:
- Gemini Enterprise: "Customer prompts, responses, and enterprise data are not used to train foundation models. Governed by Google Cloud enterprise privacy terms."
- Consumer Gemini: "Governed by consumer terms of service; interactions may be reviewed and used to improve Google products and models depending on consumer account settings."

**Gemini Code Assist Standard and Enterprise (Gemini for Google Cloud).** "Gemini doesn't use your prompts or its responses as data to train its models." Source: [How Gemini products in Google Cloud use your data](https://docs.cloud.google.com/gemini/docs/discover/data-governance) (page date 10 Dec 2026).

### 1.3 API: Gemini Developer API / AI Studio, and Gemini Enterprise Agent Platform (formerly Vertex AI)

**Gemini API Additional Terms of Service.** Source: [ai.google.dev/gemini-api/terms](https://ai.google.dev/gemini-api/terms), which redirects to aistudio.google.com/docs/terms. Page date: "Effective March 23, 2026".

Unpaid Services:
- "When you use Unpaid Services, including, for example, Google AI Studio and the unpaid quota on Gemini API, Google uses the content you submit to the Services and any generated responses to provide, improve, and develop Google products and services and machine learning technologies, including Google's enterprise features, products, and services".
- "To help with quality and improve our products, human reviewers may read, annotate, and process your API input and output. Google takes steps to protect your privacy as part of this process. This includes disconnecting this data from your Google Account, API key, and Cloud project before reviewers see or annotate it. **Do not submit sensitive, confidential, or personal information to the Unpaid Services.**"
- Europe: "If you're in the European Economic Area, Switzerland, or the United Kingdom, the terms under \"How Google uses Your Data\" in \"Paid Services\" apply to all Services, including Google AI Studio and unpaid quota in the Gemini API, even though they are offered free of charge."
- The terms give no retention period for unpaid data.

Paid Services:
- Definition: "Your access to Gemini API is a \"Paid Service\" only when accessing the API through a Cloud Project associated with an active billing account."
- "When you use Paid Services, including, for example, the paid quota of the Gemini API, Google doesn't use your prompts (including associated system instructions, cached content, and files such as images, videos, or documents) or responses to improve our products".
- "For Paid Services, Google logs prompts and responses for a limited period of time, solely for detecting and preventing violations of the Prohibited Use Policy ... and any required legal or regulatory disclosures."

Grounding with Google Search (paid and unpaid): "Google will store prompts, contextual information that you may provide, and output for thirty (30) days for the purposes of creating Grounded Results and Search Suggestions".

**Gemini Developer API zero data retention.** Source: [aistudio.google.com/docs/zdr](https://aistudio.google.com/docs/zdr) (no page date; fetched 11 Dec 2026).
- Abuse logging applies to Paid Services: "If your workload requires guaranteed zero data retention or enterprise data processing agreements, use Vertex AI."
- Grounding with Google Search, 30 days: "**There is no way to disable the storage of this information if you use Grounding with Google Search.**"
- Interactions API: "**By default, the Interactions API enables state storage**".
- Implicit caching:
  - "Gemini 3 and earlier models": RAM-only with a 24-hour TTL.
  - "**Gemini 4 models**: To increase cache hit rates, evicted prefixes may be stored at rest in durable storage (SSD) for up to 12 hours". Projects with an approved ZDR exception "are opted out of durable storage".

**Gemini Enterprise Agent Platform (formerly Vertex AI).**
- Naming: "Today, we're launching Gemini Enterprise Agent Platform ... It's the evolution of Vertex AI", and "all Vertex AI services and roadmap evolutions will be delivered exclusively through the Agent Platform". Source: [Google Cloud blog](https://cloud.google.com/blog/products/ai-machine-learning/introducing-gemini-enterprise-agent-platform), page date 22 Apr 2026.
- The ZDR doc is now titled "Gemini platform and zero data retention", with "Agent Platform" in the breadcrumb. Source: [docs.cloud.google.com/gemini/platform/resources/zero-data-retention](https://docs.cloud.google.com/gemini/platform/resources/zero-data-retention), which the old vertex-ai URL redirects to; page date 10 Dec 2026.

What that ZDR doc says:
- Training: "Google won't use your data to train or fine-tune any AI/ML models without your prior permission or instruction. This applies to all managed models on the Gemini platform, including GA and pre-GA models."
- Abuse logging: "Google may log prompts to detect potential abuse ... Only customers whose use of Google Cloud is governed by the Google Cloud Terms of Service are subject to prompt logging for abuse monitoring." No period is stated.
- Search grounding: logs are kept "for up to three (3) days ... There is no way to disable the storage of this information if you use Grounding with Google Search. If you require zero data retention, we recommend using Web Grounding for Enterprise." Maps grounding keeps data 30 days.
- Interactions API: "If you do not specify a value for store, it defaults to true for all models."
- Deep Research: it keeps session data "for a period of seven (7) days ... This feature cannot be disabled when using the Deep Research agent."
- Implicit caching: both the in-memory and the durable tiers are "Enabled by default". Both are "deleted no later than 24 hours after it's written" and "never used to train or fine-tune models". Customer-managed keys (CMEK) are not supported for the durable tier.
- Partner models:
  - Claude Fable, Mythos and CVP-enabled Claude models are logged by default, "retained for up to 30 days", unless the project is enrolled in Anthropic's Enterprise Frontier Safeguards.
  - OpenAI flagship models are logged "for up to 30 days" unless the project is approved for ZDR.
  - "Customer data is never used to train or fine-tune models."

### 1.4 Google's coding agents: Antigravity, and the retired Gemini Code Assist for individuals

**Antigravity Additional Terms of Service.** Source: [antigravity.google/terms](https://antigravity.google/terms) (no page date; fetched 11 Dec 2026).
- "When you use the Service, we record and store your user data, interaction data pertaining to your usage of the Service, related metadata connected to the Service, and any feedback you provide (\"Interactions\")."
- "We use Interactions to evaluate, develop, and improve Google and Alphabet research, products, services and machine learning technologies. ... Google employees and contractors may access, view, review and use Interactions. Please don't submit confidential information ... If you don't want your Interactions used in this way, navigate to settings to change your preference on how such data is used. Even when your Telemetry is toggled off, Google still uses your data to provide the service, process any feedback and help keep Antigravity safe."
- Deletion is by email to antigravity-support@google.com. Remote Agents data can be deleted in settings.
- Business access: "If you are accessing the Service through Gemini for business, Gemini Team Standard, Google Cloud Platform, or Google Workspace, then you are subject to the terms of use accepted or signed by your administrator".

**Antigravity docs.** Source: [antigravity.google/docs/settings](https://antigravity.google/docs/settings/) (fetched 11 Dec 2026).
- "The Enable Telemetry setting is located in the Settings panel under the Account section. When toggled on, Antigravity collects interactions for use in evaluating, developing, and improving Antigravity and models that support Antigravity."
- For the CLI: "This choice is saved with your account instead of in settings.json, and it's always off for business accounts."
- **The docs do not state the default for individual accounts.** Nearby settings on the same page do state their defaults.

**Gemini Code Assist for individuals: retired.** Source: [Gemini Code Assist consumer accounts deprecation](https://developers.google.com/gemini-code-assist/docs/deprecations/code-assist-individuals) (page date 5 Dec 2026; the old privacy-notice URL redirects here).
- "Starting June 18, 2026, Gemini Code Assist IDE extensions stopped serving requests for the Gemini Code Assist for individuals, Google AI Pro, and Google AI Ultra tiers. This also applies to usage of Gemini CLI. ... you can no longer use the Login with Google option".
- Users are told to "migrate to the Antigravity family of products".
- Before retirement, the [privacy notice](https://web.archive.org/web/20251123104829/https://developers.google.com/gemini-code-assist/resources/privacy-notice-gemini-code-assist-individuals) said (page date 12 Nov 2025; Wayback snapshot 23 Nov 2025):
  - "Google collects your prompts, related code, generated output, code edits, related feature usage information, and your feedback to provide, improve, and develop Google products and services and machine learning technologies."
  - "human reviewers may read, annotate, and process the data collected above ... storing those disconnected copies for up to 18 months."
  - "If you don't want this data used to improve Google's machine learning models, you can opt out".

---

## 2. xAI, now SpaceX Super Intelligence (SpaceXSI)

### 2.0 Naming (verified)
- **Current legal pages.** The legal pages are served at **spacexsi.com/legal/…**. The privacy policy names "SpaceX Super Intelligence LLC (\"SpaceXSI\", \"our\", \"us\" or \"we\")" ([SpaceXSI Privacy Policy](https://spacexsi.com/legal/privacy-policy), page date "Last Updated: October 27, 2026").
- **Consumer Terms.** "SpaceX Super Intelligence LLC is a Nevada company, with its principal place of business at 800 W Cesar Chavez St., Austin, TX" ([Terms of Service – Consumer](https://spacexsi.com/legal/terms-of-service), 27 Oct 2026).
- **Previous version.** It reads "At SpaceXAI LLC (\"SpaceXSI\" ...)", and its privacy contact is still "x.AI LLC" ([previous privacy policy](https://spacexsi.com/legal/privacy-policy/previous-2026-10-11), "Effective: October 11, 2026").
- **Sep 2026 filing.** The EU AI Act training summary for Grok 4.7 names the provider "SpaceXAI LLC" ([Public Summary of Training Content for Grok 4.7](https://media.x.ai/v1/website/public-summary-of-training-content-for-grok-4.7-ccaa1b02.pdf), "Last update: 21 September 2026").
- **What follows from these pages.** The legal entity reads xAI/x.AI LLC, then SpaceXAI LLC (by Sep 2026), then SpaceX Super Intelligence LLC, "SpaceXSI" (by 27 Oct 2026).
- **Leftover x.ai references.** Some x.ai addresses remain: the privacy portal at x.ai/privacy-portal, and media.x.ai. docs.x.ai redirects to docs.grok.com.
- **Press accounts (search summary, not opened):**
  - The SpaceX–xAI merger closed 2 Feb 2026.
  - xAI was rebranded "SpaceXAI" in early Jul 2026 (Engadget, Techzine).
  - Musk said on 4 Oct 2026 that SpaceXAI "will" become SpaceXSI (Reuters via StreetInsider; Jalopnik; TechRepublic).
- **Not checked: the x.ai redirect.** x.ai itself returned a Cloudflare 403 to both of my fetchers, so I could not see whether it redirects to spacexsi.com.
- **Grok on X is a separate company's service.** "SpaceXSI is a separate company from X Corp." Grok on X is "governed by the X Privacy Policy and X Terms, not this SpaceXSI Privacy Policy" (privacy policy, 27 Oct 2026).

### 2.1 Consumer: Grok on grok.com and the Grok apps

**Training.** Source: [SpaceXSI Consumer FAQ](https://spacexsi.com/legal/faq) (no page date; fetched 11 Dec 2026).
- "We may use your content and interactions with Grok (e.g., prompts, searches, and other materials you submit) along with Grok's responses to train our models. ... You control whether your data is used for training Grok."
- Setting names:
  - Mobile app: "go to Settings, Data Controls, and select or deselect \"Improve the model.\""
  - Grok.com: "Settings, Data, and then \"Improve the Model\"".
- "Once you select that your data should not be used for training, your new conversations will not be used to train our models."
- Feedback: "even if you opt out of model training, when you subsequently decide to voluntarily provide feedback, that feedback may be used for training purposes."
- Logged out: "in some regions (excluding the EU/UK), when you use Grok without logging in, you won't have the option to opt out of model training."
- **The default state of "Improve the model" is not stated** on any page I opened (see Not verified).

**Training summary for Grok 4.7.** Source: same Grok 4.7 PDF (21 Sep 2026).
- "Was data from user interactions with the AI model (e.g. user input and prompts) used to train the model? ☒ Yes".
- "Subject to privacy settings, controls, user requests, opt-outs, and our policies, SpaceXAI may use interactions with Grok to help train and improve our models, including Grok 4.7."
- "SpaceXAI does not train on X data from X users who have opted out of training."

**Licence in the Consumer Terms.** Source: [Terms of Service – Consumer](https://spacexsi.com/legal/terms-of-service) (27 Oct 2026).
- Users grant "an irrevocable, perpetual, transferable, sublicensable, royalty-free, and worldwide right to SpaceXSI to use ... such Content ... for any purpose".
- "When logged into our Service, you can select whether or not you want us to use your User Content to improve our products and services and train our models."

**EU basis.** Training rests on "legitimate interests". "Please note you can object to our use of your information to train our models in your settings." Source: [Europe Privacy Policy Addendum](https://spacexsi.com/legal/europe-privacy-policy-addendum) (fetched).

**Private Chat and deletion.** Sources: FAQ; [privacy policy](https://spacexsi.com/legal/privacy-policy) (27 Oct 2026).
- "When using Private Chat, your conversation history will not be viewable to you and will be deleted from SpaceXSI systems within 30 days."
- "When using Private Chat, where available, your content and interactions are not used for model training."
- Deleted chats: "After you indicate that you want your data deleted, it will take up to 30 days to delete from SpaceXSI systems." The FAQ adds a carve-out for data that has "been de-identified or pseudoanonymized and disassociated from your account or we have to retain them for safety, security, or legal reasons."

**Human review.** Sources: FAQ; Consumer Terms (27 Oct 2026).
- FAQ: "A limited number of our authorized personnel may review your conversations with Grok for specific business purposes, including improving model performance, investigating security incidents and potential misuse of our services, and complying with our legal obligations."
- Consumer Terms: "Our authorized personnel may review how you use the Service and your User Content for specific business purposes".
- No retention period is stated for reviewed chats.

### 2.2 Grok on X, and X posts used for training

**X Help Center, "About Grok".** Source: [help.x.com/en/using-x/about-grok](https://web.archive.org/web/20261207074842/https://help.x.com/en/using-x/about-grok). The live page returned 403, so I read the Wayback snapshot of 7 Dec 2026.
- What X may share: "X may share with xAI your public X data as well as your user interactions, inputs and results with Grok on X to train and fine-tune Grok and other generative AI models."
- Opt-out path: Settings → "Privacy & Safety" → "Data sharing and personalization" → "Grok & Third-party Collaborators" → de-select "Allow your public data as well as your interactions, inputs, and results with Grok and xAI to be used for training and fine-tuning."
- Limit of the opt-out: "the opt-out does not prevent a deployed model from learning as a result of its normal use."
- Private accounts: "by making your account private, you ... prevent your posts from being used to train Grok and xAI's underlying AI models".
- Deletion: "Deleted conversations are removed from our systems within 30 days, unless we have to keep them for security or legal reasons."
- Grok in X Chat: "X Chat conversations are end-to-end encrypted. If you add @Grok as a member of a Chat conversation, X and SpaceXAI (to provide the feature) will get access to all the messages sent in that conversation after Grok is added".

**X Privacy Policy.** Source: [x.com/en/privacy](https://x.com/en/privacy) (page date "Effective: January 15, 2026").
- "We may use the information we collect and publicly available information to help train our machine learning or artificial intelligence models".
- On third-party collaborators: "If you do not opt out, in some instances the recipients of the information may use it for their own independent purposes ... including, for example, to train their artificial intelligence models".

**On by default from July 2024 (press).** Source: [MacRumors](https://www.macrumors.com/2024/07/26/x-grok-ai-tweets-auto-opt-in/), 26 Jul 2024.
- "All X users are opted in by default, with X failing to notify customers about the change."
- "The opt-out toggle seems to have been enabled around May".
- The article quotes X's @Safety post of 26 Jul 2024.

**The Irish DPC on X and Grok**
- **8 Aug 2024.** Source: [DPC](https://dataprotection.ie/en/news-media/press-releases/dpc-welcomes-xs-agreement-suspend-its-processing-personal-data-purpose-training-ai-tool-grok).
  - X agreed "to suspend its processing of the personal data contained in the public posts of X's EU/EEA users which it processed between 7 May 2024 and 1 August 2024, for the purpose of training its AI 'Grok'".
  - This followed "an urgent High Court application brought by the DPC under Section 134". The DPC said this was "the first time that the DPC has sought to utilise its powers under Section 134".
- **4 Sep 2024.** Source: [DPC](https://www.dataprotection.ie/en/news-media/press-releases/data-protection-commission-welcomes-conclusion-proceedings-relating-xs-ai-tool-grok).
  - "the proceedings have been struck-out on the basis of X's agreement to continue to adhere to the terms of the undertaking ... on a permanent basis."
  - The same day the DPC asked the EDPB for an Article 64(2) opinion.
- **11 Apr 2025.** Source: [DPC](https://www.dataprotection.ie/en/news-media/latest-news/data-protection-commission-announces-commencement-inquiry-x-internet-unlimited-company-xiuc).
  - The DPC opened an inquiry under Section 110 "into the processing of personal data comprised in publicly-accessible posts posted on the 'X' social media platform by EU/EEA users, for the purposes of training generative artificial intelligence models, in particular the Grok Large Language Models".
  - Its purpose is "to determine whether this personal data was lawfully processed".
  - **I found no decision in this inquiry as of 11 Dec 2026** (see Not verified).
- **17 Feb 2026.** Source: [DPC](https://dataprotection.ie/en/news-media/press-releases/data-protection-commission-opens-investigation-x-xiuc).
  - A second inquiry concerns "potentially harmful, non-consensual intimate and/or sexualised images ... using generative artificial intelligence functionality associated with the Grok large language model". It covers GDPR Articles 5, 6, 25 and 35.
  - This inquiry is about image generation, not training.

### 2.3 Business and API

**API docs security FAQ.** Source: [docs.x.ai/developers/faq/security](https://docs.x.ai/developers/faq/security), which redirects to docs.grok.com (no page date; fetched 11 Dec 2026).
- "SpaceXSI never trains on your API inputs or outputs without your explicit permission."
- "By default, all API requests and responses are stored on our servers (encrypted at rest) for 30 days for auditing purposes in the event of suspected abuse or misuse. SpaceXSI does not train on this data, and it is automatically deleted after 30 days."
- ZDR is team-wide and "Self-serve: Where available, a team admin can turn it on or off". Under ZDR, inputs and outputs "are never persisted to disk".
- "**For most customers, we do not recommend enabling ZDR**".

**Enterprise FAQ.** Source: [spacexsi.com/legal/faq-enterprise](https://spacexsi.com/legal/faq-enterprise). Page date "Last updated: February 25, 2025", although the text has already been rebranded.
- "No, we do not use your business data, including inputs (prompts) or outputs (answers), for training our models. In some instances we may offer free credits in exchange for you agreeing to permit us to train on your business data."
- "Inputs and outputs are automatically deleted within 30 days, unless (a) otherwise agreed in writing, (b) SpaceXSI is legally required to retain them".
- "A limited number of authorized SpaceXSI personnel may review your data when legally required".

**Terms of Service – Enterprise.** Source: [spacexsi.com/legal/terms-of-service-enterprise](https://spacexsi.com/legal/terms-of-service-enterprise) (page date 27 Oct 2026).
- The licence is limited to providing the service, fraud and abuse handling, and "safety or compliance operations". It does not mention training.
- "All User Content will be automatically and permanently deleted no later than 30 days after the end of the interaction or session".
- Under ZDR, content is deleted on "the earlier of (a) one hour after completion of the applicable inference request; or (b) delivery of the response; and no logs, backups, persistent copies ... will thereafter be retained for any purpose, including safety, debugging, or legal compliance".
- Outside ZDR, SpaceXSI "may create and use, for any lawful purpose, de-identified and/or aggregated data".

### 2.4 Plans (Dec 2026)

**[grok.com/pricing](https://grok.com/pricing)** (fetched 11 Dec 2026):
- "One subscription. Access to everything. Grok Chat, Grok Build, Grok Bot and your X benefits on one plan."
- Personal tiers: Free $0, Plus $8, Premium $30, Super $100 and Ultra $200 a month. There are also a "Teams" tab and Enterprise.
- I did not see the name "SuperGrok" on the page.

**[X-Subscription Consumer Terms of Service](https://spacexsi.com/legal/x-subscription-terms-of-service)** (27 Oct 2026):
- These cover "Grok, Grokipedia, Grok Bot, Cursor, and other services".
- "you can select whether or not you want us to use your User Content to improve our products and services and train our models or third-party models. Private chats and other content you ask us to delete are queued and removed within 30 days".
- "Use of Grok as a feature on the X platform is not governed by these Terms."

**[Grok Build](https://grok.com/product/build)** (fetched):
- "Cursor is now Grok Build."
- Enterprise tier: "Zero data retention — No training on your data, by us or by any model provider."

---

## 3. Microsoft and GitHub

### 3.1 Consumer: Microsoft Copilot (personal Microsoft account)

**Two apps, two policies.** Since 18 Aug 2026, Microsoft's support pages split users by app version. "An updated version of the Microsoft Copilot app for web, desktop, and mobile devices is available as of August 18, 2026." Older-app users must sign in to the new app "by December 31, 2026" to keep their chats ([Privacy FAQ for Microsoft Copilot](https://support.microsoft.com/en-us/microsoft-copilot/privacy-faq-for-microsoft-copilot), fetched 11 Dec 2026).

**New app (since 18 Aug 2026).** Source: [Your activity history](https://support.microsoft.com/en-us/privacy/microsoft-copilot/activity-history) (fetched 11 Dec 2026).
- "Prompts, responses, and your file contents when using the Microsoft Copilot app aren't used to train foundation models."
- The new [privacy controls page](https://support.microsoft.com/en-us/privacy/microsoft-copilot/privacy-controls) lists only "Memory", "Shared experiences", "Chat history", "Web search" and "Personalized advertising". **It lists no model-training toggle.**
- On ads: "Personalized ads might use your chat history, saved memories, and other Microsoft data you've chosen to share".
- Shared experiences: "your Copilot chats can be used to help personalize your interactions on Bing, Edge, and MSN".
- [Copilot Terms of Use](https://www.microsoft.com/en-us/copilot/termsofuse) ("Effective: August 18, 2026"):
  - "Copilot may include both automated and manual (human) processing of data. You shouldn't share any information with Copilot that you don't want us to review."
  - "we may use Your Content to operate Copilot and improve it."
- [Microsoft Privacy Statement](https://www.microsoft.com/en-us/privacy/privacystatement) ("Last Updated: November 2026"):
  - "Microsoft Copilot also uses prompts and related data to provide and improve services, including relevant advertising."
  - In general terms: "we may use your data to develop and train our AI models".

**Old app (before 18 Aug 2026).** Source: [Privacy FAQ for Microsoft Copilot](https://support.microsoft.com/en-us/microsoft-copilot/privacy-faq-for-microsoft-copilot) (fetched).
- Training is on unless the user is excluded or opts out: "Except for certain categories of users or users who have opted out, Microsoft uses data from Bing, MSN, Copilot, and interactions with ads on Microsoft for AI training. This includes ... your voice and conversation activity with Copilot, including the images or files you upload."
- Excluded:
  - Entra ID users.
  - Microsoft 365 Personal and Family users in the apps.
  - Signed-out users.
  - Under-18s.
  - Users who opted out.
  - "Users in Brazil, China (excluding Hong Kong), Israel, Nigeria, South Korea, and Vietnam".
  - **The EEA is no longer listed as excluded**, although the 2024 announcement excluded it. When it was dropped is not verified.
- Retention: "By default, we store conversation activity for 18 months."
- Human review: "Some Copilot conversations are subject to both automated and human review for product improvement and digital safety purposes" and "an opt-out of human review is not available."
- Setting names: "Privacy > Training on conversation activity and Training on voice conversations". "Opting out will exclude your future conversation activities from being used for training these AI models." Source: [old Copilot privacy controls](https://support.microsoft.com/en-us/microsoft-copilot/microsoft-copilot-privacy-controls) (fetched).

**The 2024 announcement.** Source: [Microsoft Copilot blog, "Transparency and Control in Consumer Data Use"](https://web.archive.org/web/20250103230312/https://www.microsoft.com/en-us/microsoft-copilot/blog/2024/08/16/transparency-and-control-in-consumer-data-use/) (page date 16 Aug 2024; the live URL now redirects to the blog index, so I read a Wayback copy).
- "We will soon start using consumer data from Copilot, Bing, and Microsoft Start (MSN) (including interactions with advertisements) to help train the generative AI models in Copilot."
- "We will start providing these opt-out controls in October, and we won't begin training our AI models on this data until at least 15 days after we notify consumers".
- "we will not offer this setting or conduct training on consumer data from the European Economic Area (EEA) until further notice."

### 3.2 Business: Microsoft 365 Copilot

Source: [Data, Privacy, and Security for Microsoft Copilot](https://learn.microsoft.com/en-us/copilot/microsoft-365/microsoft-365-copilot-privacy) (ms.date 9 Dec 2026; the page now uses "Microsoft Copilot" for the work product).
- "Prompts, responses, and data accessed through Microsoft Graph aren't used to train foundation LLMs, including those used by Microsoft Copilot."
- "While abuse monitoring, which includes human review of content, is available in Azure OpenAI, Microsoft Copilot services have opted out of it."
- Admins set retention through Purview: "Admins can also use Microsoft Purview to set retention policies for the data related to chat interactions with Copilot."
- The old-app FAQ adds: "Conversations from Microsoft 365 Copilot ... are not used to train Copilot's generative AI models."

### 3.3 API: Azure OpenAI / "Models sold by Azure" in Microsoft Foundry

Source: [Data, privacy, and security for Models sold by Azure](https://learn.microsoft.com/en-us/azure/foundry/responsible-ai/openai/data-privacy) (ms.date 18 May 2026; change log "17 November 2026 — Updated Modified Abuse Monitoring program").

No training:
- Inputs and outputs "are NOT available to OpenAI or other providers of Models sold by Azure"
- They "are NOT used to train any generative AI foundation models without your permission or instruction."

Human review:
- Flagged samples are reviewed "by automated means including by AI models such as LLMs by default, with additional reviews by human reviewers as necessary."
- "The human reviewers are authorized Microsoft employees who access the data via point wise queries using request IDs, Secure Access Workstations (SAWs), and Just-In-Time (JIT) request approval".
- For EEA deployments, the reviewers are in the EEA.

Modified Abuse Monitoring:
- With approval, "the data storage and human review process described above is not performed. However, automated review may still be conducted".
- "For models made available on or after November 1, 2026, Modified Abuse Monitoring will no longer be available, beginning on a future date to be announced. From that date, these models will be subject to Microsoft's updated approach to data retention, access, and safety monitoring, including for customers with an existing Modified Abuse Monitoring approval. Customers will receive at least 30 days' notice". Same wording on [Abuse monitoring](https://learn.microsoft.com/en-us/azure/foundry/openai/concepts/abuse-monitoring) (ms.date 13 May 2026).

The 30-day figure:
- The current pages **state no storage period** for the human-review store.
- The "up to 30 days" figure comes from the older page: "To detect and mitigate abuse, Azure OpenAI stores all prompts and generated content securely for up to thirty (30) days" ([Azure OpenAI data privacy, Wayback 22 Nov 2023](https://web.archive.org/web/20231122215006/https://learn.microsoft.com/en-us/legal/cognitive-services/openai/data-privacy), ms.date 1 Nov 2022).
- By the May 2025 snapshot (ms.date 23 Feb 2024) that sentence had already been removed.

### 3.4 GitHub Copilot

**Changelog announcement.** Source: [GitHub changelog, "Updates to our Privacy Statement and Terms of Service: How we use your data"](https://github.blog/changelog/2026-03-25-updates-to-our-privacy-statement-and-terms-of-service-how-we-use-your-data/) (page date 25 Mar 2026).
- "from April 24 onward we will begin using interaction data—specifically inputs, outputs, code snippets, and associated context—from Copilot Free, Pro, and Pro+ users to train and improve our AI models unless you opt out. Copilot Business and Copilot Enterprise users are not affected by this update."
- "Enterprise and organization-provided accounts remain governed by your Data Protection Agreement. Your data will not be used for AI training."
- Prior choices carry over: "If you previously opted out of the setting allowing GitHub to collect this data for product improvements, your preference has been retained."
- Affiliates: shared data may be used by "GitHub affiliates, including Microsoft" for AI development, and "your opt-out preferences ... travel with the data".
- Private repositories: "We do not use private repository content at rest to train AI models." However, interaction data generated while working in a private repository is covered.
- EEA and UK basis: AI development is listed "as a legitimate interest".

**Docs.** Source: [Managing Copilot policies as an individual subscriber](https://docs.github.com/en/copilot/how-tos/manage-your-account/manage-policies) (fetched).
- "Starting on April 24, 2026, if you have a Copilot Free, Copilot Pro, Copilot Pro+, or Copilot Max plan, GitHub may use your interactions ... to train and improve AI models."
- Opt-out: "Select the \"Allow GitHub to use my data for AI model training\" dropdown menu and click Disabled."
- "GitHub does not use Copilot Business or Copilot Enterprise customer data to train AI models."

**Terms of Service, Section J.3.** Source: [GitHub Terms of Service](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service) (page date "Effective date: April 27, 2026").
- "You also grant GitHub and its Affiliates a license to collect and use your Inputs and Outputs to develop, train and improve artificial intelligence and machine learning models ... unless (a) you opt out through your account settings, or (b) your use of the Service is governed by a GitHub Customer Agreement or volume licensing agreement."
- "This license does not, however, permit GitHub or its Affiliates to share your Inputs or Outputs with third-party AI model providers for their own independent model training purposes."

---

## 4. Meta

### 4.1 Consumer: Meta AI on Facebook, Instagram, WhatsApp, Messenger and the Meta AI app

**Training on chats.** Source: [Meta newsroom, "Making AI Work Harder for Europeans"](https://about.fb.com/news/2025/04/making-ai-work-harder-for-europeans/) (page date 14 Apr 2025, updated 27 Mar 2026).
- "People's interactions with Meta AI – like questions and queries – will also be used to train and improve our models."
- "This is how we have been training our generative AI models for other regions since launch."
- 27 Mar 2026 clarification: "we may train our AIs on messages that people choose to share with our AI features."

**Meta AI Terms of Service** ([facebook.com/legal/ai-terms](https://www.facebook.com/legal/ai-terms), "Effective May 13, 2026"; WebFetch reader, because facebook.com blocked a raw download):
- The terms cover "how we use your interactions with AIs to personalize your experiences and ads, and improve AI at Meta."
- Review: "In some cases, Meta will review your interactions with AIs" and "this review may be automated or manual (human)". Content may be reviewed "through third-party vendors in some instances".
- "When information is shared with AIs, the AIs will sometimes retain and use that information."
- "deleting individual messages, entire threads, or even your account may not delete our copy of your personal information"
- "Do not share information that you don't want the AIs to use and retain, such as information about sensitive topics."
- No retention period is stated.

**Chats used for ads and content.** Source: [Meta newsroom, "Improving Your Recommendations on Our Apps With AI at Meta"](https://about.fb.com/news/2025/10/improving-your-recommendations-apps-ai-meta/) (page date 1 Oct 2025).
- "We will start personalizing content and ad recommendations on our platforms based on people's interactions with our generative AI features."
- Notifications began "on October 7, 2025", and the change takes effect "on December 16, 2025".
- Sensitive topics: Meta says it doesn't use "religious views, sexual orientation, political views, health, racial or ethnic origin, philosophical beliefs, or trade union membership" from chats for ads.
- WhatsApp: chats there count only if the account is in the same Accounts Center.
- Scope: "We're rolling out these changes in most regions".
- Meta's post does not name the excluded regions. [The Verge](https://www.theverge.com/news/789168/meta-ai-chats-personalized-advertising) (1 Oct 2025) does:
  - "the launch won't include the UK, the European Union, or South Korea while the company sorts out regulatory requirements"
  - "you can't opt out of having your AI chats used for personalization."

**Incognito Chat.** Source: [WhatsApp blog](https://blog.whatsapp.com/introducing-incognito-chat-with-meta-ai-a-completely-private-way-to-chat-with-ai) (page date 13 May 2026; WebFetch reader).
- "no one can read your conversation, not even us"
- "Your messages are processed in a secure environment that even Meta cannot access"
- "Your conversations are not saved"
- "by default, your messages disappear"
- "Built on top of our Private Processing technology"
- Rollout is "over the coming months".
- The post cites no audit and does not say whether Incognito data is excluded from training or ads, though "not saved" implies it is.

### 4.2 EU: training on public posts and AI interactions (resumed May 2025)
- **Meta, 14 Apr 2025** (same newsroom post):
  - "we will soon begin training our AI models on the interactions that people have with AI at Meta, as well as public content shared by adults on Meta Products".
  - EU users get notifications with "a link to a form where people can object".
  - "public data from the accounts of people in the EU under the age of 18 is not being used".
- **[DPC statement on Meta AI](https://www.dataprotection.ie/en/news-media/latest-news/dpc-statement-meta-ai), 21 May 2025:**
  - Meta "provided updated documentation to the DPC in respect of its plans to begin training of its generative AI model(s) on 27 May 2025".
  - The DPC records Meta's improvements, among them an "Updated and easier to use Objection Form" and "Ensuring Objection Forms work in-app".
  - It required "a report ... expected in October 2025".
  - "private posts are not in scope".

### 4.3 Business and API
- **Llama API.** "We do not use your prompts or model responses to train our AI models." Source: [Meta AI blog, LlamaCon](https://ai.meta.com/blog/llamacon-llama-news/), page date 29 Apr 2025; WebFetch reader. The post gives no retention period.
- I did not research Meta's business-messaging AI (Business AI).

---

## 5. Timeline, 2025–2026 (verified dates unless marked)

| Date | Company | Change | Source |
|---|---|---|---|
| 25 Feb 2025 | xAI | Enterprise FAQ dated this day: no training on business data; deletion within 30 days | [Enterprise FAQ](https://spacexsi.com/legal/faq-enterprise) |
| 11 Apr 2025 | X / xAI | Irish DPC opens inquiry into training Grok on EU users' public X posts | [DPC](https://www.dataprotection.ie/en/news-media/latest-news/data-protection-commission-announces-commencement-inquiry-x-internet-unlimited-company-xiuc) |
| 14 Apr 2025 | Meta | Announces EU training on adults' public content and Meta AI interactions, with an objection form | [Meta](https://about.fb.com/news/2025/04/making-ai-work-harder-for-europeans/) |
| 29 Apr 2025 | Meta | Llama API: no training on prompts or responses | [Meta AI blog](https://ai.meta.com/blog/llamacon-llama-news/) |
| 21 May 2025 | Meta | DPC statement; Meta to begin EU training on 27 May 2025 | [DPC](https://www.dataprotection.ie/en/news-media/latest-news/dpc-statement-meta-ai) |
| 27 May 2025 | Meta | EU training begins (date as given to the DPC) | same |
| 13 Aug 2025 | Google | Temporary Chats (72 h); "Gemini Apps Activity" renamed "Keep Activity"; sample of uploads used to improve services | [Google](https://blog.google/products/gemini/temporary-chats-privacy-controls/) |
| 2 Sep 2025 | Google | Upload sampling applies to uploads from this date | same (footnote 2) |
| 1 Oct 2025 | Meta | Announces AI chats as a signal for ads and content from 16 Dec 2025; notices from 7 Oct; not in EU/UK/South Korea (press) | [Meta](https://about.fb.com/news/2025/10/improving-your-recommendations-apps-ai-meta/), [The Verge](https://www.theverge.com/news/789168/meta-ai-chats-personalized-advertising) |
| 3 Oct 2025 | Microsoft | Foundry privacy doc extended to all "Models sold by Azure" | [MS Learn change log](https://learn.microsoft.com/en-us/azure/foundry/responsible-ai/openai/data-privacy) |
| 12 Nov 2025 | Google | Last version of the Code Assist for individuals privacy notice: training with opt-out; 18-month reviewed copies | [Wayback](https://web.archive.org/web/20251123104829/https://developers.google.com/gemini-code-assist/resources/privacy-notice-gemini-code-assist-individuals) |
| 16 Dec 2025 | Meta | AI-chat ad and content personalization takes effect | [Meta](https://about.fb.com/news/2025/10/improving-your-recommendations-apps-ai-meta/) |
| 15 Jan 2026 | X | X Privacy Policy effective: data may "help train our machine learning or artificial intelligence models" | [X](https://x.com/en/privacy) |
| 2 Feb 2026 | xAI | SpaceX–xAI merger closes (search summary, not opened) | — |
| 17 Feb 2026 | X / xAI | DPC opens inquiry into Grok sexualised images (Arts 5, 6, 25, 35) | [DPC](https://dataprotection.ie/en/news-media/press-releases/data-protection-commission-opens-investigation-x-xiuc) |
| 23 Mar 2026 | Google | Gemini API Additional Terms effective (unpaid = training plus human review; paid = no training) | [Terms](https://ai.google.dev/gemini-api/terms) |
| 25 Mar 2026 | GitHub | Announces training on Copilot Free/Pro/Pro+ interaction data from 24 Apr unless the user opts out | [Changelog](https://github.blog/changelog/2026-03-25-updates-to-our-privacy-statement-and-terms-of-service-how-we-use-your-data/) |
| 27 Mar 2026 | Meta | Newsroom clarification: may train on messages users share with AI features | [Meta](https://about.fb.com/news/2025/04/making-ai-work-harder-for-europeans/) |
| 22 Apr 2026 | Google | Vertex AI becomes "Gemini Enterprise Agent Platform" | [Google Cloud](https://cloud.google.com/blog/products/ai-machine-learning/introducing-gemini-enterprise-agent-platform) |
| 24 Apr 2026 | GitHub | Training on individual Copilot interaction data begins (opt-out); ToS and Privacy Statement effective 27 Apr | [Docs](https://docs.github.com/en/copilot/how-tos/manage-your-account/manage-policies), [ToS](https://docs.github.com/en/site-policy/github-terms/github-terms-of-service) |
| 13 May 2026 | Meta | Incognito Chat with Meta AI announced; Meta AI Terms effective | [WhatsApp](https://blog.whatsapp.com/introducing-incognito-chat-with-meta-ai-a-completely-private-way-to-chat-with-ai), [AI Terms](https://www.facebook.com/legal/ai-terms) |
| 18 Jun 2026 | Google | Code Assist for individuals and Gemini CLI consumer login stop; users moved to Antigravity | [Google](https://developers.google.com/gemini-code-assist/docs/deprecations/code-assist-individuals) |
| early Jul 2026 | xAI | Rebrand to "SpaceXAI" (search summary, not opened) | — |
| 18 Aug 2026 | Microsoft | New Copilot app; its pages say prompts, responses and files "aren't used to train foundation models"; no training toggle listed | [MS Support](https://support.microsoft.com/en-us/privacy/microsoft-copilot/activity-history) |
| 21 Sep 2026 | xAI | Grok 4.7 training summary: user interactions used for training (provider "SpaceXAI LLC") | [PDF](https://media.x.ai/v1/website/public-summary-of-training-content-for-grok-4.7-ccaa1b02.pdf) |
| 4 Oct 2026 | xAI | Musk says SpaceXAI will become SpaceXSI (search summary, not opened) | — |
| 11 Oct 2026 | xAI | Privacy policy effective under "SpaceXAI LLC (\"SpaceXSI\")" | [spacexsi.com](https://spacexsi.com/legal/privacy-policy/previous-2026-10-11) |
| 27 Oct 2026 | xAI | Privacy policy and all Terms under "SpaceX Super Intelligence LLC" | [spacexsi.com](https://spacexsi.com/legal/privacy-policy) |
| 1 Nov 2026 | Microsoft | Cut-off: models released on or after this date will lose Modified Abuse Monitoring (start date TBA, 30 days' notice) | [MS Learn](https://learn.microsoft.com/en-us/azure/foundry/responsible-ai/openai/data-privacy) |
| 16 Nov 2026 | Google | Separate Gemini training control; History-off and temporary chats kept ~2 months (was 72 h); Privacy Notice updated | [Google](https://blog.google/innovation-and-ai/products/gemini-app/updated-controls/) |
| 17 Nov 2026 | Microsoft | Foundry change log: "Updated Modified Abuse Monitoring program" | [MS Learn](https://learn.microsoft.com/en-us/azure/foundry/responsible-ai/openai/data-privacy) |
| 24 Nov 2026 | Google | New "Chat content including text & attachments" toggle widely rolling out, on by default (press) | [9to5Google](https://9to5google.com/2026/11/24/gemini-history-ai-training/) |
| 2 Dec 2026 | Google | Gemini Apps Privacy Hub last updated (current text above) | [Privacy Hub](https://support.google.com/gemini/answer/13594961?hl=en) |
| 10 Dec 2026 | Google | Workspace Privacy Hub and Gemini-platform ZDR doc last updated | links in 1.2 and 1.3 |

Earlier context (pre-2025):
- **Jul 2024.** X opts users into Grok training by default (MacRumors, 26 Jul 2024).
- **8 Aug and 4 Sep 2024.** DPC High Court action; X permanently stops training on EU posts from 7 May–1 Aug 2024.
- **16 Aug 2024.** Microsoft announces consumer Copilot training, with opt-out controls from Oct 2024 and the EEA excluded.

---

## 6. Not verified

1. **grok.com "Improve the model" default.**
   - What I checked: the FAQ and Terms describe it as a choice, and the EU basis is legitimate interest, which implies opt-out.
   - What's missing: no page I opened states the default.
   - The X-side toggle was on by default in July 2024 (press).
2. **x.ai → spacexsi.com.** Whether x.ai now redirects to spacexsi.com is unchecked; x.ai returned Cloudflare 403 to both fetchers.
3. **xAI corporate history.** The merger close (2 Feb 2026), the "SpaceXAI" rebrand (Jul 2026) and Musk's 4 Oct 2026 statement are search summaries only. The legal-entity names above are verified from the pages themselves.
4. **Cursor and Grok Build.** That SpaceX bought Cursor (14 Aug 2026, per a prior note citing Wikipedia) is not re-checked. "Cursor is now Grok Build" is verified on grok.com.
5. **DPC decision on Grok training.** I found no draft or final decision in the Apr 2025 Grok-training inquiry. My web-search budget ran out before I could check the DPC news index or any EDPB Art. 65 step, so this is "not found", not "none exists".
6. **Antigravity telemetry default for individuals.**
   - Not stated in the terms or the docs.
   - Two forum answers (Oct–Nov 2026) are from a non-staff account (Discourse `staff=false`), so I did not rely on them. One of them says logs are still kept for abuse detection with telemetry off.
7. **Microsoft consumer Copilot.**
   - When the EEA (and UK) dropped off the training-exclusion list.
   - Whether the new app (since 18 Aug 2026) uses chats for any training besides "foundation models", such as ads or other models.
   - A Microsoft consumer page dated 12 Mar 2026, which a search summary says states training is opt-in. I could not open it; it redirected.
   - The rename of the Microsoft 365 Copilot app to "Microsoft Copilot" in Aug 2026 (search summary).
8. **Azure retention period.** The current human-review storage period for Models sold by Azure is not stated on the current pages. "Up to 30 days" is a 2022–2023 statement.
9. **Meta.**
   - Whether the EU, UK and South Korea exclusions from AI-chat ad personalization still hold in 2026.
   - Whether non-EU users can opt out of training on their Meta AI chats.
   - How long Meta keeps AI chats and human-reviewed chats.
   - Meta's privacy center and privacy policy pages render only through JavaScript and blocked raw downloads.
   - The Private Processing whitepaper versions (V1 10 Jun 2025, V2 16 Mar 2026, V3 20 Oct 2026) come from a prior note and were not re-checked.
10. **GitHub Copilot retention periods.** Retention for prompts, suggestions and engagement data is not checked; the Copilot Trust Center is JavaScript-only.
11. **Google.**
    - Abuse-log retention for the paid Gemini API and the Agent Platform: both say only "limited period" or give no period.
    - Retention of unpaid Gemini API data: not stated in the terms.
    - Whether "Keep Activity" was on by default throughout 2025–2026: the current "History" default is verified.
    - The "(Coming soon)" Personal Intelligence ads change is not yet live.
    - Whether Google renamed the Agent Platform docs again: the ZDR page title now says "Gemini platform".
