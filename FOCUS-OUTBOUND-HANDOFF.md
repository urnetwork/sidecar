# Handoff to whoever runs the outbound campaigns: "Get more from your AI"

*2026-12-05. For the person who reviews and sends the outbound campaigns in mmm/outbound. The ur.io pages have their own note: [FOCUS-SITE-HANDOFF.md](FOCUS-SITE-HANDOFF.md).*

## What changed

The outbound plan now leads with sidecar's focus, **"Get more from your AI"**, and every email follows the owner's minimal rule (UI-43): a headline, at most two points, and one action. This is merged to mmm's main as 410cd422f. The owner's words are recorded in mmm/outbound/PLAN.md §7, Q-OB-53, and the rules in §6.

- **The plan:** the reason to buy is now getting more from your AI, cheaper and easier. Privacy stays the gate, at no extra charge. The proof will be the harness bench's measured results.
- **The emails:** 62 to 98 words each. Open `mmm/outbound/mocks/index.html` to read them as they'd arrive.

| Email | Subject | Words |
|---|---|---|
| Launch | Get more from your AI, as a team | 98 |
| Developers | Get more from your AI in a terminal | 72 |
| Product | Get more from your AI agents | 81 |
| IT and operations | Get more from your AI on your machines | 84 |
| Security | More from your AI, and what we see | 98 |
| General | Get more from your AI, together | 83 |
| Reply | A question about getting more from AI | 62 |
| Bot | Get more from your AI with Bot | 93 |
| Burner | A new address for every site | 90 |

The Bot email keeps the owner's enclave line in the approved words (Q-OB-35, Q-OB-36). The security email keeps "The cryptography isn't audited yet" (Q-OB-29).

## Before anything is sent

- **The launch waits for more of the build.** Each template's `needs` lists what its email names: the console and the agents' record (M11), the reviewer (M12a), and Team (M6).
- **No numbers.** No email carries "10x" or "5x" until the bench has measured them.
- **Privacy at no extra charge.** At first this means local models, since the first version's remote models have no TEE. Check it against the prices before launch.
- **Two items for the owner to decide** were added to §2:
  - a confidence row: getting more from their AI is "not yet tested" as a reason to buy;
  - a tenth kill signal: "the amplifiers don't pay".
- **The "My AI agents" taps** may rise just because the emails now lead with AI. Read that share beside the interviews (§3).

## Rules (PLAN.md §6)

- The headline is "Get more from your AI", never "API".
- At most two points an email.
- No figure before the bench has measured it.
- Say "private inference in verified hardware", never "complete privacy".
- Never call sidecar "audited".
- No competitor talk.

## Not done

`mmm/DECPLAN.html` still shows the old reason to buy. Its generator, `outbound/lib/deck.mjs`, needs the new focus, then a rerun of `node build.mjs deck`.
