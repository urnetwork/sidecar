# Handoff to the implementation developer: the Bot and Burner icons

*2026-12-23. For whoever builds the five tabs in the apps, and their shared shell in the sdk. The design is [DESIGN-ICON.md](DESIGN-ICON.md). No app code has changed. Line numbers are from each repo's `origin/ui-parity/base` that day: sdk d3593b444, apple 5341791e, android b7792efa4, mmm 1adefab1c, linux b776ecd6, windows d94e231a. Those branches move daily, so search for the names.*

## In short

Bot becomes a spiral of the connector. It turns, and fades at its edges, while an agent works. Burner becomes a wheel of faces, and the next face comes to the top while mail moves in the background. The owner approved both, and no question is open.

| Step | What | Waits for |
|---|---|---|
| 1 | The new still icons replace the flame and the robot in all five apps | nothing. **Start now** |
| 2 | The sdk says when Bot works and when Burner works | nothing. The owner decided Burner's rule (Q-ICON-1) |
| 3 | The icons move | step 2 |

## Read first

1. Open [design/icons/index.html](design/icons/index.html) in a browser and switch both icons on. That page is the reference for shape and motion.
2. DESIGN-ICON.md sections 1 (sizes), 5 (when they move) and 6 (each platform). Read 2 and 3 when you draw the motion.
3. The mockups show both icons in place: [the apps](design/mocks/ui-app.html) and [ur.io](design/mocks/ui-site.html). Bot turns on the screens where an agent works, such as T5.

## Step 1. The still icons

| App | Where |
|---|---|
| Apple | `bot.svg` and `burner.svg` go into the imagesets `ur.symbols.tab.bot` and `ur.symbols.tab.burner`. Drop their two `.fill` sets, and have `image(isSelected:)` in MainNavigationTabLabel.swift:28 give these two the same image either way. BotRunHead.swift:190 and BurnerArea.swift:28 use the same names, so they follow |
| Android | res/drawable/main_nav_bot.xml and main_nav_burner.xml, with `android:fillType="evenOdd"` and `android:fillAlpha="0.8"` on Burner's faded faces. Drop the two `_filled` files and their four uses in MainNavViewModel.kt:366-377 and 398-408. BotRunPage.kt:379 follows |
| Web | `BurnerIcon` and `BotIcon` in app/AppTabIcons.jsx:73 and 84, and the landing page's own copies in components/ExplodedConnect.jsx:159 and 170 |
| Linux | `kBurner` and `kBot` in app/src/sidecar/Icons.hpp:22. `IconPath` assumes a 24 box and has no opacity, and `MakeIcon` (Kit.cpp:294) fills by the winding rule. These need a 32 box, an opacity and even-odd. RunHead.cpp:177 follows |
| Windows | The glyphs in Core/Navigator.h:56 and 58, drawn by SidecarShell.cpp:111 and 453 and RunHead.cpp:70. These come from an icon font, which can't hold faded faces, so the two sections need a drawing instead. `kit::MakeRowPathIcon` fills by the nonzero rule |

Everywhere, choose the drawing by real pixels: `bot-tiny.svg` and `burner-tiny.svg` where size × screen scale is under 30. That means the web, Linux and Windows sidebars at 1x and 1.25x, the Mac's on a 1x monitor, and the 16-unit mark in Bot's head on any screen under 2x.

## Step 2. The signal, in the sdk

| What | Where |
|---|---|
| `Working bool`, as `json:"working"`, on each tab | `SidecarShellTab`, sidecar_shell_view_controller.go:34 |
| Set it beside the badges when the tabs are built | `snapshot`, :512 |
| A `working` change beside `unread`, `areas`, `bar` and `sync` | `sidecarShellChanged`, :200, and `followOwner`, :424 |
| Bot: true while any program's `busy` is `working`. `Programs().Subscribe("", …)` gives every program's status and its changes | sidecar_shell_owner.go:26, sidecar_programs.go:654 |
| Bot, an agent of another harness, such as Claude Code: the state its harness last wrote is `working`. After 15 quiet minutes it reads `offline`, so there's nothing more to check | `SidecarAgentStateWorking`, sidecar_agents_feed.go:21 |
| Bot, a run sent to a session that's open in another harness: its state is `working` | `SidecarAttachedWorking`, sidecar_attached_rows.go:22 |
| Burner, a message coming in: the revision of `ImapHints()` rises. The badges already follow it, so copy that | sidecar_badges.go:169 |
| Burner, a message going out: the outbox's `sending` stage, not `on_way` | sidecar_mail_outbox.go:46 and 296 |
| Burner, an unsubscribe: nothing tells of one today. Count those running around the effect's `Run` | sidecar/mail_unsubscribe.go:671 |
| Hold each answer for at least a second. The time is a setting, like the shell's others | |

- With the sdk attached to the `ur` daemon, the shell hears no mail, so Burner stays still there. Bot's signal still arrives, by asking the daemon once a second. Close that subscription while the app is hidden.
- The web page's sdk has no sidecar core, so both are false there (sidecar_shell_owner_js.go).

## Step 3. The motion

**iPhone.** The system draws the bar, and plays an animated image by itself. This is the code we tested in the iOS 18.5, 26.0, 26.5 and 27.2 simulators:

```swift
// One picture: a 40 pt drawing that the bar places as a 32 pt icon.
let frame = UIImage(cgImage: picture, scale: 3, orientation: .up)
    .withRenderingMode(.alwaysTemplate)
    .withAlignmentRectInsets(UIEdgeInsets(top: 4, left: 4, bottom: 4, right: 4))
let loop = UIImage.animatedImage(with: frames, duration: 4)!.withRenderingMode(.alwaysTemplate)

.tabItem { VStack { Image(uiImage: loop).renderingMode(.template); title } }
```

- Bot is `bot-busy.png` turned through 360° in 4 s. Burner is six faces in 9 s, starting from the face now on top.
- iPhone Duo's side bar plays them too. An iPad's top bar shows titles only, so nothing moves there.
- At 30 pictures a second that's 120 for Bot, about 7 MB at 3x, and 156 different ones for Burner, about 9 MB. Repeat one picture through each hold. Make them when work first starts.
- Go back to the still image as the loop passes a resting place: Bot's start, every 4 s, or one of Burner's holds. On all four versions it lands exactly there, with no blink.
- Time that change with an exact timer, such as a `DispatchSource` timer with `.strict`, counted from when you set the loop. With `asyncAfter` it came 0.2 s late, and Bot jumped by 18°.

**Everywhere else** the app draws its own icon. DESIGN-ICON.md section 6 has a starting point for each. Turn Bot's finished picture and never redraw it. Burner's `tick` and `wheelAt` in the approved page can be copied almost as they are.

## Easy to miss

- **Don't clip.** The busy spiral and the topknot reach past the 32-unit box. Draw into 40 units, and check the selected tab's highlight on Android and Windows.
- **Even-odd for Burner.** With the other rule, the eyes and mouths fill in. Bot looks the same either way.
- **Scale `bot-busy.png` once** to the pixels you need, then turn that copy.
- **On iPhone, don't set new pictures from the app.** At 15 a second it took 9 to 14% of a processor.
- **On iOS 17.2, setting the image on `UITabBarItem` is no way around.** It plays only until SwiftUI next updates the tabs, as at a badge change.
- **On the web, let CSS pick the drawing,** with a `resolution` media query, as the mockups do. A window moved to another screen fires no `resize`.
- **On the web, don't save `working`.** shellStore.js:52 and 70 pass tab ids only, and :52 keeps them for the next visit.
- **Early access shows these icons too,** above an explainer. They never move there.
- **Say it in words.** The tab's accessible name gains the busy dot's word. Every app but the web has it translated already, as `program_status_working` or `bot_agent_status_working`.

## Done when

- [ ] No app draws the flame for Burner or the robot for Bot.
- [ ] Nothing is clipped, and the faces can be told apart, at 1x, 1.25x, 1.5x, 2x and 3x, in both themes.
- [ ] Bot turns while an agent works, here or on another device, and comes to rest with its open end at the lower right. It stays still for Waiting, Idle, Offline and Needs you.
- [ ] One arriving message brings the next face to the top. Switching on mail alone moves nothing.
- [ ] With reduced motion on, nothing moves and the word is still read.
- [ ] On iPhone, the app uses no more of the processor while Bot turns than while it rests.
- [ ] The sdk's tests cover each source, the one-second hold, the daemon and the web page.
- [ ] Tried on a real iPhone, and on both displays of an iPhone Duo. We tested only in simulators, and the Duo on one display.
- [ ] The changes listed under "What this changes in other documents" are made.
