# Handoff to the implementation developer: "Post-AI Privacy" and the products slices

*2026-12-24. For whoever builds ur.io in the mmm repo. The design is [DESIGN-THIRD-PASS.md, entry 5](DESIGN-THIRD-PASS.md#5-urio-post-ai-privacy-and-real-screens-on-the-products-stack-ui-112). No site code has changed. Line numbers are from mmm's `origin/main` at 2c9856434 and `origin/ui-parity/site-products` at c52e3d31c. Both move daily, so search for the names.*

## In short

Two changes to ur.io. The privacy page opens with "Post-AI Privacy", over the same policy. On the products page, seven slices of the stack show a real app screen in place of a small abstract drawing.

| Step | What | Where | Waits for |
|---|---|---|---|
| 1 | The privacy page's heading and badge | `main` | nothing. **Start now** |
| 2 | Six still slices: L8, L7, L6, L5, L3, L1 | `ui-parity/site-products` | nothing for the drawing; the open questions below before it ships |
| 3 | L4, the slice that moves | the same | step 2's component, and its drawing |
| 4 | The check that keeps the slices equal to the app | the same | step 2 |

This is third-pass work. Step 1 is small and stands alone.

## Look first

Open [design/mocks/ui-products-slices.html](design/mocks/ui-products-slices.html) in a browser, from a checkout that has the mmm repo beside this one, since it takes its fonts from there. Click a layer to see its slice in the stack. Each one stands face on further down.

The source of each screen is one small file in [design/mocks/slices](design/mocks/slices), with the shared styles in `kit.css`. Take the markup and styles from there. Don't ship the mock's page.

## Step 1. The privacy page

- The page is drawn twice: `ur.io/react/src/pages/LegalDoc.jsx:31` (badge) and `:32` (heading), and `ur.io/astro/src/content/Legal.astro:22` and `:23`. Change both, or the parity check fails.
- **For `privacy` only:** the badge becomes `t("footer.privacyPolicy")`, which all six languages already have. The heading becomes a new string, "Post-AI Privacy". The document's own title, "Products Privacy Policy", moves to the top of the document as its heading, above "Last modified".
- `terms` and `vdp` don't change.
- **Don't edit `ur.io/docs/legal/privacy.md`.** The heading is page copy, not policy, so the policy's date stays. `ui-parity/site-private` is changing that file now, and this step doesn't touch it.
- The browser title and the footer's link stay "Privacy Policy". The app stores and both apps link here as the policy.

## Step 2. The still slices

In `ExplodedConnect.jsx`, each deck is an `<svg>` from `ART[key]` (line 1389, and 1460 for `route`). Its `<g class="detail">` is the picture that shows when the deck is selected, by `--d` (line 557).

1. Remove that `<g class="detail">` from `tls`, `mail`, `evs`, `encl`, `tee` and `harn`. `route` has none: fade its grid of dots out as `--d` rises instead. Keep the chips, the sealed boxes and the front row.
2. Put the screen beside the `<svg>`, inside the plate, as HTML with opacity `--d`. `kit.css`'s `.uiwrap` does this, and each slice's usable height is in `design/mocks/tools/build_products_slices.py`.
3. The deck's words in `words` (line 1376) and their `teardownPic…` strings lose their last use. Delete the ones nothing reads.

| Deck | Screen | Its source |
|---|---|---|
| `tls` | BR2, Bridge: home-server | `slices/tls.html` |
| `mail` | B1, Burner's home | `slices/mail.html` |
| `evs` | T46, Which file? | `slices/evs.html` |
| `encl` | B11, the indexer's status | `slices/encl.html` |
| `harn` | Attached sessions | `slices/harn.html` |
| `route` | BR1, Bridge by device | `slices/route.html` |
| `sdk` and the three app layers | no change | |

## Step 3. L4, the slice that moves

**Not drawn yet on 2026-12-24:** `slices/tee.html` still holds the model picker it replaces. Start with step 2.

`slices/tee.html`: Bot mid-run on a private model. The answer arrives word by word, and the Bot icon turns in the tab bar. The owner asked for this one to be "more alive".

- It moves only while it is the selected slice and on screen. The page already sets `data-asleep` when the stack is off screen (line 1246); pause on that too.
- Only opacity and transforms change, and the answer's space is reserved, so nothing moves while words arrive.
- With reduced motion it shows the finished answer, still. The parity check renders the page that way, so it must come out the same each time.
- The icon is the approved spiral of [DESIGN-ICON.md](DESIGN-ICON.md), never the robot that the app's recorded pictures still show.

## Step 4. The words

**A slice says only what the app says.** Read its words from the app's strings by name, so that a changed string changes the slice and a missing one fails the build.

- Already in mmm, in `ur.io/react/src/i18n/app/sidecar/` on `ui-parity/web-next`: Burner's and the indexer's words.
- Not there yet: Bridge, Which file?, Attached sessions and the run. In the Android app they are `bridge_section_public`, `bridge_own_device`, `bridge_tagged_device`, `bridge_reachable`, `bot_file_which`, `bot_file_changed_by`, `attached_title`, `attached_queued`, `bot_agent_status_working`, `bot_run_reply_to` and `bot_run_cost_answer` (`strings.xml` on `ui-parity/android-next`).
- Names, addresses, file names and times are sample data. Keep them in one place, since the slices and the devices around L1 must agree.

## Easy to miss

- **Prices are live.** L4's amounts are marked `data-price` in the mock. None may be hardcoded (COMPUTE §48.12).
- **L5's warning stays whole** ("…could expose all of it"), unless the owner answers Q-UI-114 otherwise.
- **`bitprecipice` may be somebody's network.** L7 shows mail addresses at it. Don't ship until the name is reserved for URnetwork or replaced (Q-UI-117).
- **L6 promises a name the app can't show yet.** It says "by Codex on laptop", but `file_open_target.go:180` in this repo sends a raw device ID, and a file on a disk has no writer at all. That is a fix in the core.
- **Screen readers** skip the screens (`aria-hidden`), as they skip the drawings today. The callout has to stand alone, on phones too, where only the larger words can be read.
- **Arabic.** The stack's callouts already read right to left. The screens inside must as well.

## Open questions

Each has a recommended answer in entry 5. Build to the recommendation, and keep these four easy to change until the owner answers:

| Question | Recommended |
|---|---|
| Q-UI-113. A new sentence for L3 | "Send work to Codex, Claude Code and other harnesses from any of your devices, and give them every model through ur's gateway." |
| Q-UI-114. L5's warning on the slice | Keep it |
| Q-UI-115. The provider L5 names | One that has qualified on the day the page ships. The mock's Hippius is a placeholder |
| Q-UI-118. "the key stays on this device", on L8 | "the key stays on home-server", in the app too |

## Done when

SITE-8 (the privacy page) and SITE-9 (the slices) in entry 5 hold, the site's own checks pass, and the page looks right at 390, 1024 and 1440 px, in Arabic, and with reduced motion.

Merge to mmm's `main` when ready. Another developer deploys ur.io.
