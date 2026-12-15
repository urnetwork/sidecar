# Frontier labs and company data: research notes (2026-12-11)

These notes are for the outbound plan's seventh one-tap answer, the owner's "Disconnect your data from the frontier labs with true privacy" (mmm/outbound/PLAN.md, Q-OB-55), and for entry 20 of [DESIGN-SECOND-PASS.md](../../DESIGN-SECOND-PASS.md), which makes sidecar's side of it true. Every claim in the notes carries its link, and a short verbatim quote and date where they matter. Each file ends with a "Not verified" list.

| File | What it covers |
|---|---|
| `terms-openai-anthropic.md` | OpenAI and Anthropic: consumer versus business and API, on training, retention, human review and opt-outs; the NYT orders; the competing-model clauses; aggregate analysis of API traffic; a dated 2025–2026 timeline |
| `terms-google-xai-microsoft-meta.md` | Google (Gemini app, Workspace, Gemini API, Agent Platform, Antigravity), xAI (now SpaceX Super Intelligence LLC), Microsoft (consumer Copilot, Microsoft 365 Copilot, Foundry), GitHub Copilot and Meta AI, on the same points; a timeline |
| `surveys.md` | 38 sources, 2023–2026, newest first, most of them surveys and reports, each with its question wording, sample, dates and link; a synthesis that keeps measurement apart from opinion |
| `incidents.md` | About 95 incidents in six groups: company data reaching labs and the bans that followed; exposure by the labs' products and vendors; retention forced or changed; labs competing with or cutting off customers; prompt-injection leaks; adjacent vendors' training-terms controversies; a timeline |
| `sidecar-promise.md` | What sidecar's design lets the copy promise, every route by which work reaches a lab, and the gaps the copy must respect, with line numbers in the sidecar repo at `2aef0615` |

The paper notes are in factury's research/papers:
- `trust-attitudes-use-of-ai-2025.md`: the University of Melbourne and KPMG global study;
- `genai-divide-2025.md`: MIT NANDA;
- `ai-neutrality-2026.md`: Vanderbilt Policy Accelerator;
- `scalable-extraction-training-data-2023.md`: Nasr et al., on extracting training data from production models.

The raw downloads are kept with the research, outside the repository. They are untrusted, and were never executed.

## What the record supports, in one paragraph each

**Training.** Most labs' personal plans train on chats by default:
- ChatGPT Free, Plus and Pro, with Codex on a personal account following the same setting;
- the Gemini app for adults, since its November 2026 settings;
- GitHub Copilot Free, Pro and Pro+, since 24 Apr 2026;
- Grok, unless "Improve the model" is off, its default not stated;
- Meta AI.

Claude's consumer plans train when the person's required choice allows it. Microsoft's new consumer Copilot app says it doesn't train foundation models. Business plans and APIs don't train by default, with two documented qualifications: OpenAI's safety-classifier training on a subset of self-serve API content since about 23 Nov 2026, and Anthropic's aggregate study of API transcripts.

**Retention and review.** Deletion within 30 days is the norm, but not absolute:
- flagged content is kept longer, up to 2 years at Anthropic;
- Gemini keeps human-reviewed chats up to 3 years, even after deletion;
- Anthropic's Covered Models keep prompts 30 days even under zero retention, since 9 Jun 2026;
- a court made OpenAI keep deleted consumer chats and non-ZDR API outputs from 13 May to 26 Sep 2025, and produce 20 million logs (affirmed 5 Jan 2026).

**Competition.** The cut-offs (Windsurf, Jun 2025; OpenAI, Aug 2025; subscription logins in third-party tools, 2026) and the clauses barring competing products are documented. So is the labs' own products competing with companies built on them. No source documents a lab using customers' usage data to decide what to build, and no survey measures the fear.

**Surveys.**
- **What they measure.** They measure leakage and legal or IP exposure, not the labs as such.
- **The trend.** Cisco: IP concern fell from 69% to 55% and leak concern from 68% to 64% between 2023 and 2024; bans fell from 28% to 7% by 2026, in a chart that also counts limits on what may be entered.
- **Behaviour.** About half of employees who use AI have put company information into public tools (Melbourne and KPMG, 2025).
- **Developers.** Privacy is a gate, not a reason to switch: Stack Overflow 2025 and 2026.

**The mechanism.** Production models have emitted memorized training data (Nasr et al., 2023). That is why training on a company's code or documents is a route by which they could reach others.
