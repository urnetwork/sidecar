# Handoff to the ur.io site developer: "Get more from your AI"

*2026-12-05. For the developer who builds ur.io's pages. The decisions are in DESIGN-UI.md, UI-33 and UI-37 to UI-43. The outbound campaigns have their own note: [FOCUS-OUTBOUND-HANDOFF.md](FOCUS-OUTBOUND-HANDOFF.md).*

## What was decided

sidecar's focus is getting more from your AI: making AI cheaper and easier to get value from. The headline is **"Get more from your AI"**. The owner corrected an earlier "API": "`Get more from your AI` not `Get more from your API` AI not API" (UI-37). Phrases about API spending, like "value from API tokens", keep "API".

The owner also asked for minimal messages and pages (UI-43): a headline, the few points that matter, and one action.

## The CLI page (ur.io/cli)

**Replaced on 2026-12-29** by the page whose words and look the owner approved that day: no points, no number, no "Works with" and no feature boxes. It shows `ur harness`, `ur bash` and `ur mcp` using each other, the files, the tools with their commands, the local models, the agents, and one link to the docs. The spec is DESIGN-UI.md's **CLI page**, its words are mmm's `ur.io/astro/src/config/cli-page.js`, and INTEGRATION.md's SITE-7 checks it. What follows is the page until then.

Built on a local branch since 2026-12-23, not published. The spec is DESIGN-UI.md's **CLI page** with D-UI-105, which says what waits and what releases it, and the mock is `w-cli` in [design/mocks/ui-site.html](design/mocks/ui-site.html).

1. **The headline:** "Get more from your AI".
2. **Nine points:**
   - "36× value on file work, projected, by pairing smaller models with a larger mentor", its number the model picker's, projected until the bench measures it (CO-90; DESIGN-COMPUTE §40.16). The owner approved its record for this page on 2026-12-24, "Show it as projected" (DESIGN.md owner decision 1222)
   - "Fewer deviations: a goal-focused harness keeps models focused on delivering value", with no number
   - "Zero lock-in: mix and match any model and coordinate across machines, including private inference in verified hardware"
   - "Zero extra charge for privacy: end-to-end encryption tools built in: file storage, email, private models"
   - "Instant results: continuously deploy and support users"
   - "Full audit trail: runs, changes and approvals are logged in your encrypted storage for review and compliance", narrower than the owner's "every action", since the hooks of an attached harness can miss one
   - "Zero waits: maximum parallel scheduler keeps deliveries on time" (UI-44; DESIGN-COMPUTE §34's scheduler; it shows once tests on the joined code prove it)
   - "No work left behind: open questions and unmerged work stay in view until you finish or drop them" (UI-46; DESIGN-COMPUTE §36's open threads; it shows once tests on the joined code prove it)
   - "Secrets stay secret: sensitive info you type goes straight to the tool, never to the model, and is redacted from your locally encrypted history" (UI-47; DESIGN-COMPUTE §37's human-only input and redaction; it shows once tests on the joined code prove it)
3. **Works with:**
   - Models: OpenAI, Grok, Claude\* and Antigravity\*, with the footnote "\* API plans only".
   - Enclaves: AWS and GCP.
   - Private decentralized infrastructure: Cathedral, "enclaves", with "URnetwork and Cathedral can run commands inside.", and engy, "decentralized inference".
4. **The install box**, then the technical features as boxes linking to their docs, as README.md's Services boxes do.

## The landing page and /install

Merged to mmm's main as 3f566edf0 (owner approved, 2026-12-05), from the branch `site/minimal-hero-1204` (3dae19b1d).

- **Home:** the hero is the heading and "Get connected". The subtitle, the audit badge and the platform icons are gone. Later the same day the owner changed the heading to **"Privacy Rebuilt"**, translated in all six languages, and removed the badge above it: on mmm's main as f4317734e, from the branch `site/own-ur-peace-1205` (256573c5f).
- **Search and share text** follows the heading: the home page's title "URnetwork: Privacy Rebuilt — Free VPN Alternative", its description ("We're rebuilding the internet as a privacy network, …", which keeps "privacy network" as a plain description), the link-preview image's text and the /install video's name, with the title and description translated and restamped. On the branch `site/seo-privacy-rebuilt-1205`, not yet merged. `llms-full.txt` and `index.md` regenerate from these at build time.
- **/install:** the audit badge moves here, under the hero's subtitle, still linking to the scoped /audit page. It reuses the existing `home.auditBadge` string, so no new translations are needed.

## Rules

- **Figures:** *(Since 2026-12-29 no page shows a figure of value, speed or share, and SITE-7 checks that. The rule holds for the number's record in the claim ledger, and for a page that takes it.)* The mentor point's number is the model picker's highest tag for a combination with a mentor, labeled projected until the bench measures it, then measured, as it is. It is rounded down, never "up to", and footnoted with the pair, the baseline (Opus 5.5 working alone in sidecar), the prices' date and what it is made of, a local worker marked local and free (CO-90, Q-PICK-4, CO-92; DESIGN-COMPUTE §40.16). No other point carries a number.
- **TEE:** say "private inference in verified hardware", never "complete privacy".
- **Audits:** never say sidecar is "audited" (Q-OB-29). "Audit trail" is the feature, not a claim.
- **engy:** its first-version models have no TEE, so every name in "Works with" says what it is.
- **Comparisons:** "Works with" lists names; it never compares us with anyone.

## Related

- README.md and design/pitch6 already lead with the focus.
- The console's welcome says "Get more from your AI" (DESIGN-COMPUTE.md §7.11).
- The heading is drawn as waves of light inside the letters on desktop layouts (781 px and wider), and stays the site's plain white heading in the mobile layout (780 px and under). At the top of the page the light is turned up, and it eases back as the painting opens. Its colors are white, light blue, light yellow and magenta (the owner's pick, 2026-12-05); the letters' outline is thin; and where the light blends with the painting, the painting is drawn bent: the brighter the light, the further from straight under it the painting is taken from. First merged as 58b5c2d56 (`site/ripple-heading-1205`), now as shipped in f4317734e. Its values are named constants in `ur.io/react/src/components/rippleHeadingRenderer.js`.
- Settled (2026-12-08): the number's baseline is Opus 5.5 working alone in sidecar (DESIGN-COMPUTE §40.8), and "Fewer deviations" carries no number.
