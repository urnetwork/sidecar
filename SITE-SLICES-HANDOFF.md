# Handoff to the implementation developer: "Post-AI Privacy" and the products slices

*2026-12-24. For whoever builds ur.io in the mmm repo. The design was entry 5 of the third pass, and is folded since 2026-12-25: into [DESIGN-UI.md, "ur.io"](DESIGN-UI.md#urio), and parts C to G into its "Five features of 2026-12-24". Its numbers changed there: UI-112 to UI-155 are UI-138 to UI-181, and Q-UI-112 to Q-UI-133 are Q-UI-139 to Q-UI-160. Entry 6 is [DESIGN-COMPUTE.md §59](DESIGN-COMPUTE.md#59-privacy-tiers-for-models-and-providers). Below, the note keeps the numbers it was written with. No site code has changed. Line numbers are from mmm's `origin/main` at 2c9856434 and `origin/ui-parity/site-products` at c52e3d31c. Both move daily, so search for the names.*

## In short

Two changes to ur.io. The privacy page and the products page both open with "Post-AI Privacy". On the products page, the stack goes from eleven layers to eight, in a new order, four slices show a real app screen in place of a small abstract drawing, and one shows our repositories. The callouts read left to right, and the privacy line moves to the foot of the stack.

| Step | What | Where | Waits for |
|---|---|---|---|
| 1 | The privacy page's heading and badge | `main` | nothing. **Start now** |
| 2 | The title, and the new order: models, mail, storage, SDK, routing, under the app's three layers. No enclaves, TLS edge or harnesses | `ui-parity/site-products` | nothing |
| 3 | The part that puts a screen on a plate | the same | nothing |
| 4 | Four slices that move: the models, mail, storage and routing | the same | step 3's component. Mail can't ship before Burner has its rules and "Done with this login" (parts C and F), nor the models before entry 6's tier page is live (Q-UI-123), nor storage before the app searches at each letter (Q-UI-124) and finds files by mail (part E), nor routing before Bridge has part D (Q-UI-126) |
| 5 | The open source slice, with its counting script in the site's build | the same | step 3's component |
| 6 | The words, copied from the app's, and a person's comparison before each release | the same | step 3 |

This is third-pass work. Step 1 is small and stands alone.

## Look first

Open [design/mocks/ui-products-slices.html](design/mocks/ui-products-slices.html) in a browser, from a checkout that has the mmm repo beside this one, since it takes its fonts from there. Click a layer to see its slice in the stack. Each one stands face on further down.

The source of each screen is one small file in [design/mocks/slices](design/mocks/slices), with the shared styles in `kit.css`. Take the markup and styles from there. Don't ship the mock's page.

## Step 1. The privacy page

- The page is drawn twice: `ur.io/react/src/pages/LegalDoc.jsx:31` (badge) and `:32` (heading), and `ur.io/astro/src/content/Legal.astro:22` and `:23`. Change both, or the parity check fails.
- **For `privacy` only:** the badge becomes `t("footer.privacyPolicy")`, which all six languages already have. The heading becomes a new string, "Post-AI Privacy". The document's own title, "Products Privacy Policy", moves to the top of the document as its heading, above "Last modified".
- `terms` and `vdp` don't change.
- **Don't edit `ur.io/docs/legal/privacy.md`.** The heading is page copy, not policy, so the policy's date stays. `ui-parity/site-private` is changing that file now, and this step doesn't touch it.
- **The products page takes the same string.** On `ui-parity/site-products` it replaces `products.heroHeading`, "Privacy Super App", in all six languages (`Products.jsx:65`). That page ships with the new stack, so leave `products.teardownHeading` on `main` until then.
- The privacy page's browser title and the footer's link stay "Privacy Policy". The app stores and both apps link here as the policy.

## Step 2. The new order

`reorder()` in `design/mocks/tools/build_products_slices.py` is the exact list of what changes from today's stack, and the page it builds is the result. In `ExplodedConnect.jsx` and `explodedStack.js`:

1. `LAYERS` and `DECKS` take the new order. Remove `encl`, `tls` and `harn` everywhere: their plates, callouts, boxes and tab groups, and all three sealed lines between plates (`model`, `agents` and `mail`), since each ended at one of them.
2. Two plates change size, so each plate is still at least as wide as the one above it: `tee` takes the small size, and `evs` the next one.
3. Whatever names `tls` as the top plate (the gap over it, the privacy ring) must name the first plate instead.
4. The numbers run from L8 to L1. **The callouts are one list in the stack's order,** left, right, left, right, the privacy line last: `rail` alternates in `LAYERS`, and each layer's anchor moves to its callout's side. `left_to_right()` has the rows' layout (`rows` in `layoutCallouts`). A tablet lays the list in rows of two and a phone in one column, so the five `.rail` groups go.
   **The privacy ring** (`.membrane`) moves into L1's deck, under its plate, and shows as the stack opens. The other devices' rings match it, and each link between devices is a tube with a padlock. `islands()` has it all, with the phone's flat drawing. From each ring an exit link runs: to a dot in a country's color (`EXITS`; take the colors from `sdk/color_hex.go`), or by a white arrow to another of the devices (`VIAS`). Only a desktop or a server may be the target of an arrow, since only those run as exits. Two links come in (`INGRESS`): a visitor to an API on the home server, `myapi`, and one to an app on the desktop, `myapp`, at the same names the Bridge screen lists. Each ends at that device's ring, never at an edge of ours: TLS ends on the device.

   **The horizon** (UI-153, UI-154) is `horizon()` in the builder. It is a trial, so build it last and keep it separable:
   - **The hold.** `.stageRow` is sticky in `.hold`, which is taller by `--hold` (1.1 windows). `--pin` stops the row where its stage's foot meets the window's. No ancestor may have `overflow: hidden`, or it won't stick: use `clip`.
   - **One camera.** `shift()` moves it from today's place to `LOW`, by how far the hold has gone. `project()` uses the same numbers for the canvas behind the stack, so near and far lie on one plane. Change both together. It ends with no turn (`rz: 0`), so that every ring's edge is level with the horizon.
   - **Two arrangements.** `SATS`, `EXITS` and `INGRESS` place things for the high view, `LOWLY` for the low one, and each frame is between them. The islands are at the links' own height: a raised island looks tilted from the side.
   - **The canvas** draws only while the camera is lowered and the section is in view. While the camera moves, the links are redrawn too: a frame's drawing took about 6 ms in the middle case and 14 ms at the slowest, on a busy Mac. Measure it again on the real page.
   - **Opening a layer by hand** works during the hold. Scrolling on by a tenth of it gives the network back.
   - **Reduced motion and phones** have no hold. `?tilt=0.5` holds the camera there, for pictures. Keep the labels clear of the links at 1440 and 1024.
5. The dotted part of the span at the left now runs past the models alone.
6. Words change, in all six languages:

   | Layer | Title | Sentence |
   |---|---|---|
   | L8 | Fully auditable and safe | A network that encrypts your device’s data end to end across it, and hides who you are from the sites you visit, anywhere in the world. Security rules, on by default, stop what causes problems: bulk mail, torrents and connections to known malware. All of it is open for anyone to audit. |
   | L7 | Flexible routing options | Tap Connect and it picks the best route for you. Or choose the provider, the mode, a fixed IP, strong anonymization and post-quantum encryption yourself. A team shares one network, with its own rules. |
   | L6 | Trustless model based on encryption | You don’t have to trust us. By default, the app seals your traffic to the providers that carry it, so our servers can’t read it. Every dot is a real provider: pale while testing, green when added, coral when rejected. |
   | L5 | Private models | Private models run in sealed hardware from verified sellers that compete on price. Local models are included, free, and fully run the app’s sandboxes on your own device. |
   | L3 | Quickly use your data | Search all of it in an instant. Files are linked to the conversations about them, so you can find one by what was said. All of it is fully encrypted: private to you, and accessible to all your devices, and the models and harnesses you choose. |
   | L2 | 100% open source and encrypted | Every layer runs on the same open-source SDK, free for anyone to read, audit or embed. Everything you store has full post-quantum encryption, and only you hold the keys. Then the link "Audited by Cure53, November 2026" |
   | L1 | Your own private cloud | Simple to use and scales with you. Your devices, enclaves, remote harnesses and TLS endpoints, working as one. Each one is a private island with its own address, and every link between them is encrypted. |

   L4 keeps its own. On the plates, storage's note becomes "fully encrypted", and L2's name "open source".
7. The phone's tab bar takes the approved Bot and Burner icons.

The enclave among the devices around L1 stays.

## Step 3. The screens on the plates

In `ExplodedConnect.jsx`, each deck is an `<svg>` from `ART[key]` (line 1389, and 1460 for `route`). Its `<g class="detail">` is the picture that shows when the deck is selected, by `--d` (line 557).

1. Remove that `<g class="detail">` from `mail`, `evs` and `tee`. `route` has none: fade its grid of dots out as `--d` rises instead. Keep the chips, the sealed boxes and the front row.
2. Put the screen beside the `<svg>`, inside the plate, as HTML with opacity `--d`. `kit.css`'s `.uiwrap` does this, and each slice's usable height is in `design/mocks/tools/build_products_slices.py`.
3. The deck's words in `words` (line 1376) and their `teardownPic…` strings lose their last use. Delete the ones nothing reads.

| Deck | Screen | Its source |
|---|---|---|
| `tee`, `mail`, `evs`, `route` | step 4 | `slices/tee.html`, `slices/mail.html`, `slices/evs.html`, `slices/route.html` |
| `sdk` | step 5 | `slices/sdk.html`, drawn by `tools/repo_lines.py` |
| the three app layers | no change to the drawing | |

## Step 4. The four slices that move

**Models** (`slices/tee.html`): Bot mid-run on a private model, in two scenes. It reads a lease in the person's own inbox and answers word by word. Then it finds the events in that inbox and adds them to the calendar.

**Mail** (`slices/mail.html`): Burner's Main inbox. Mail arrives, and the person's rule unsubscribes them from a list. The Burner wheel turns one face for each. Then the person signs up at a shop with a new address, gets its code, and is done with that login. One round is 26 s. Three things on it differ from the app as built: the sheet shows the new address and password before Fill and save (B8's drawing, where Android makes them at the tap), Copy code stands beside the code, and a burned address says Burned where Copy was.

**Storage** (`slices/evs.html`): a word is typed, the list answers at each letter, and only the matching files are left by the last. Then a file is found by words in an email about it, and opens as a preview and in the editor. Four things on it aren't in the app yet: the line that says why a file was found, the lit words in it (`#303b5b` behind white), the first tap opening a preview (the build opens the file at once), and answers at each letter.

**Routing** (`slices/route.html`): a finger goes through Bridge, opening the laptop's harnesses, home-server's TLS name and the enclave, then makes a new enclave with one tap. One round is 21.8 s. Its two amounts carry `data-price`, as the models slice's do.

- A slice moves only while it is the selected one and on screen. The page already sets `data-asleep` when the stack is off screen (line 1246); pause on that too.
- Only opacity and transforms change, so nothing else on the page shifts.
- With reduced motion each shows its end, still. The parity check renders the page that way, so it must come out the same each time.
- The icons are the approved spiral and wheel of [DESIGN-ICON.md](DESIGN-ICON.md), never the robot and flame that the app's recorded pictures still show.
- The first four messages in mail are the ones the models slice reads. Keep them the same.

## Step 5. The open source slice

`design/mocks/tools/repo_lines.py` counts the lines on `main` of our eight main public repositories, takes each one's last three commits that grew it, and writes `slices/repos.json` and `slices/sdk.html`. Run it with `--count <folder with the checkouts>`.

- Move it into the site's build, on fresh shallow clones of the public repositories, deep enough for 80 commits. Keep the last `repos.json` in the repo, for when a count fails (Q-UI-131).
- **Never add a repository that isn't public.** Its name and size would be published.
- The old board drawing goes. Keep its `clipPath`: the beam's rings take their shape from it.

## Step 6. The words

**A slice says only what the app says.** Copy its words from the app's strings, in each language. **No build check compares them** (Q-UI-116, UI-157): before each release a person opens each screen in the app beside its slice and corrects what differs. Add that to the site's release steps, with the list of screens from entry 5's table.

- Already in mmm, in `ur.io/react/src/i18n/app/sidecar/` on `ui-parity/web-next`: Burner's and the indexer's words.
- Not there yet: Bridge, Which file? and the run. In the Android app they are `bridge_own_device`, `bridge_tagged_device`, `bridge_reachable`, `bot_file_which`, `bot_file_changed_by`, `bot_run_reply_to` and `bot_run_cost_answer` (`strings.xml` on `ui-parity/android-next`).
- Names, addresses, file names and times are sample data. Keep them in one place, since the slices and the devices around L1 must agree.

## Easy to miss

- **Prices are live.** The models slice's amounts are marked `data-price` in the mock. None may be hardcoded (COMPUTE §48.12).
- **Rules in Burner are new.** The mail slice shows one that unsubscribes. The app doesn't have it yet: it is part C of entry 5.
- **The "Audited" seal keeps its scope** round the edge, and the callout gets a link to /audit. Don't use it on another plate: Burner, Bot and storage weren't audited.
- **One-tap enclaves and harnesses on Bridge's rows are new too:** part D. Keep the seller, its pill and the price beside the button.
- **The calendar card names who approved it.** Keep that line: a run that has read mail can't write to a calendar unasked (COMPUTE §23.9).
- **`bitprecipice` is the owner's network** since 2026-12-24 (Q-UI-117, which is Q-UI-144 in the other documents), so the addresses shown at it are safe to ship. Don't show an address at any other.
- **Storage promises a name the app can't show yet.** It says "by Codex on laptop", but `file_open_target.go:180` in this repo sends a raw device ID, and a file on a disk has no writer at all. That is a fix in the core.
- **Screen readers** skip the screens (`aria-hidden`), as they skip the drawings today. The callout has to stand alone, on phones too, where only the larger words can be read.
- **Don't test Safari from its own snapshots.** Playwright's WebKit and `WKWebView.takeSnapshot` flatten 3D, so the upper plates seem to lie on the open one. Safari itself draws the stack right: checked on an iPad simulator, 2026-12-24. Use `simctl io screenshot` or a real screen.
- **L8 names three security rules.** They are in the connect engine and on by default: `ip_smtp_policy.go` (bulk mail), `ip_security_dmca.go` (torrents) and `ip_security_cfaa.go` (addresses on public malware and botnet lists). If a default changes, the sentence changes with it.
- **Firefox can hold a loop still** on a page where nothing else moves: the routing slice did in an early draft, and `.ui-route-keep`, which moves nothing, wakes it. Look at each slice in Firefox once it is a component.
- **"This phone" must not cover its neighbours.** Its label hangs from the plate's near corner. Where that is over the laptop or the home server, `drawNetworkLabels` centres it in the gap between them, and the labels' backing is now no wider than their words.
- **Arabic.** The stack's callouts already read right to left. The screens inside must as well.

## Decided

The owner answered on 2026-12-24. What each means here:

| Question | Answer |
|---|---|
| Q-UI-121. A rule that unsubscribes without a tap each time | Yes. The slice waits for the app |
| Q-UI-123. The models slice's provider | Chutes, with the pill "Privacy light". The slice ships once the app has the tiers (entry 6, [MODEL-TIERS-HANDOFF.md](MODEL-TIERS-HANDOFF.md)) |
| Q-UI-124. Storage searches at each letter | Yes, names. The slice waits for the app |
| Q-UI-126. One tap creates an enclave | Yes, after the first. The slice waits for the app |
| Q-UI-127. Whose mail may find files | All but spam; deleted mail last, under a fold. The slice shows neither |
| Q-UI-129. A login the person is done with | Trash for 30 days. Its address bounces at once |
| Q-UI-122, Q-UI-125, Q-UI-130. Three sentences | The table in step 2 has the final words |
| Q-UI-133. A file just saved | "Changed just now by you" |
| Q-UI-112. "Post-AI Privacy" in other languages | Translated in all six |
| Q-UI-116. Keeping the slices equal to the app | A person, before each release. No build check |
| Q-UI-117. `bitprecipice` | Reserved |
| Q-UI-120. The card for a mail read | The inbox's address, the sender and the subject, in the apps and the console too |
| Q-UI-131. Line counts | Counted at each build of the site; if a count fails, the last good ones stay |

Nothing is open.

## Done when

SITE-8 (the privacy page), SITE-9 (the slices) and SITE-10 (the line counts) in entry 5 hold, the site's own checks pass, and the page looks right at 390, 1024 and 1440 px, in Arabic, and with reduced motion.

Merge to mmm's `main` when ready. Another developer deploys ur.io.
