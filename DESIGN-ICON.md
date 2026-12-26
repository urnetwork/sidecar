# The Bot and Burner icons: a spiral that turns, and a wheel of faces

The owner approved both drawings on 2026-12-23, then decided the two questions that were left: the [tiny drawing](#1-three-drawings-by-size) for plain screens is in, and [Burner turns while mail moves](#5-when-they-move). [design/icons/index.html](design/icons/index.html) is the approved drawing: open it in a browser to see both icons at rest and busy. They replace the flame and the robot, and the mockups of [the apps](design/mocks/ui-app.html) and [ur.io](design/mocks/ui-site.html) show them in place. No app code has changed. [ICON-HANDOFF.md](ICON-HANDOFF.md) says what to build, in order.

![Both icons at rest and busy, in a tab bar in both themes, and the three drawings by size](design/icons/overview.png)

## Owner statements

> ICON-1 (2026-12-23): "I want to work on two icon designs: 1. the bot icon i want to be a spiral of the connect icon shape. We need to create a sampling of the connector shape points every 1px distance, and be able to draw  smooth spline into the shape of the connector. Then we need to render a spline using a radial lerp towards towards the center to simulate flatting a spiral wrapping around a cylinder going into depth. Use a depth of D per turn, and a perspective multiplier of M towards the center for each depth of D. So one turn of the connector should lerp to the cetner by u/M, so for example m=1.2. I want to render the connector spiral so that the width of spiral also adjusts by the M multiplier, so the path is rendered at a smooth width gradient. When the bot is busy, I want the connector spiral to turn and fade out at the visual edges, to look like a spiral on a turning cylinder projected into 2.5d. 2. the burner icon i want to be a wheel of faces where the faces turn on a wheel and the active face is highlighted. When the burner is running in the background i want the wheel of faces to turn. Can you mock both of these for me please?"

> ICON-2 (2026-12-23, of the mock): "The icon designs look good. Write sidecar/DESIGN-ICON.md and commit all related files and handoff for the implementer to the sidecar branch."

## Requirements

| Id | Requirement | Source |
|---|---|---|
| ICON-R1 | Bot's icon is the connector's outline, sampled every 1 px and drawn as a smooth spline | ICON-1 |
| ICON-R2 | It winds into depth: each turn is M times smaller than the one before, and the line narrows by the same M, smoothly | ICON-1 |
| ICON-R3 | While Bot is busy, the spiral turns and fades out at its visual edges | ICON-1 |
| ICON-R4 | Burner's icon is a wheel of faces, with the active face highlighted | ICON-1 |
| ICON-R5 | While Burner runs in the background, which means while mail moves, the wheel turns | ICON-1, Q-ICON-1 |
| ICON-R6 | Movement always means that work is happening now | DESIGN-UI.md "Indefinite", Q-UI-89 |
| ICON-R7 | Every state has a word, and reduced motion is honored | DESIGN-UI.md:300, Q-UI-104 |
| ICON-R8 | Every tab has an icon and a title, one tint, and marks of at least 3:1 contrast | Q-UI-18, mmm/DESIGNSTYLE.md |

## What exists today

Line numbers are from each repo's `origin/ui-parity/base` on 2026-12-23. Those branches move daily.

- **The five tabs are being built now**, with the flame and the robot from the mockups. On iPhone, Mac and Android each has a second, filled drawing for the selected tab.
- **Nothing says that Bot or Burner is working.** The sdk's shared tab carries an id, a first screen and a badge (`SidecarShellTab`, sdk/sidecar_shell_view_controller.go:34).
- **On iPhone the system draws the tab bar** (`.tabItem`, app/network/iOS/Navigation/MainTabView.swift:115). In the other apps the app draws its own icon.

The sizes in use:

| Where | Size |
|---|---|
| iPhone's tab bar, Android's bar and rail | 32 pt or dp |
| Mac's sidebar | 16 pt |
| The sidebars on the web, Linux and Windows | 20 px |
| Beside the agents' count in Bot's head | 16 |
| The empty side of a section's first screen | 48 |

## 1. Three drawings, by size

All numbers here are in units. The icon is a box of 32 units centered on 0,0 with y pointing down, so on a phone one unit is one point.

| Drawing | Use it | Bot: M, turns, stroke | Burner: the active head, the others | The other faces |
|---|---|---|---|---|
| **Large** | at 64 px and up. No screen needs it yet | 1.2, 7, 1.1 | 5.2, 3.45 | a ring with that person's own features, at 62% |
| **Small** | under 64 px | 1.5, 2.5, 2 | 5.2, 3.45 | a ring with two eyes, at 80% |
| **Tiny** | wherever size × screen scale is under 30 real pixels | 1.8, 1.75, 2.4 | 6.2, 2.5 | a solid dot, at 80% |

So a 20 px sidebar icon is tiny on a 1x or 1.25x screen and small from 1.5x up, and the Mac's 16 pt is tiny only on a 1x monitor. The picture above shows why: at 20 real pixels the small drawing's faces run together, while the tiny one still shows a face on top of a wheel.

**Leave room, and never clip.** A busy Bot reaches 18 units from the center and the wheel's topmost point 17, or 19 and 18 in the tiny drawing, while the box ends at 16. Draw into an area of 40 units, 4 past the box on each side. The icon still takes up 32 in the layout.

## 2. Bot

**The outline.** `GlobeConnector.svg` from the apps, sampled every 1 px in its 256 px box, gives 887 points. Center them on 0,0 and run them clockwise. A closed Catmull-Rom spline through them gives `C(u)`, the place `u` of the way round, and the direction there.

**The spiral.** At turn `t`, counted from the outer end:

```
position(t) = M^-t · C(0.13529 - t)
width(t)    = M^-t · stroke · 32/3
```

- `width` is in the outline's own pixels, like `position`. Both shrink by the same factor at every point, so the line tapers smoothly and each turn is exactly M times smaller than the last.
- D, the depth of one turn, cancels out. One turn is always D deep and shrinks by M, so M alone sets the look.
- A straight lerp from one turn to the next would leave a corner where turns meet. `M^-t` meets it at every whole turn and has none.
- 0.13529 is where the outer end sits: the foot of the right side. Both ends are round.
- Scale by `3/32 · M^0.25`, about the Connect icon's width, and turn clockwise by `atan(128 · ln M / 887)`, because the winding leans every side by that angle.

**Busy.** A longer spiral runs on past both ends and fades to nothing there:

```
reach      = ln 1.2 / ln M                   the turns it takes to grow by 1.2
from, to   = -reach, turns + reach
opacity(t) = ease((t - from) / (1.6 · reach)) · ease((to - t) / (0.6 · to))
ease(v)    = v² · (3 - 2v), with v held between 0 and 1
```

It turns clockwise, once in 4 seconds. The drawing itself never changes, only its angle, so draw it once and turn the picture.

**Starting.** The speed rises to 90° a second within about a second, and the busy drawing takes over from the still one in 0.6 s. Bring the new drawing to full before the old one starts to fade, or the icon dips.

**Stopping.** The spiral finishes its turn, slowing down, so its end always rests in the same place. That takes up to 4.8 s. The fade is gone after 0.6 s, so the icon already looks at rest on its way home.

## 3. Burner

**The wheel.** Six people, clockwise from the top: smile, glasses, parting, moustache, wink, topknot. After `turn` faces have gone by, person `k` stands here:

```
angle  = 60° · (k + turn), clockwise from the top
near   = ease(1 - steps from the top)              1 on top, 0 from one step away
head   = 3.45 + 1.75 · near                        tiny: 2.5 + 3.7 · near
out    = 9.6 + 0.4 · near                          tiny: 9.6 + 0.2 · near
center = (out · sin angle, 1.1 - out · cos angle)
lit    = ease((near - 0.35) / 0.3)                 the solid head's opacity
faded  = (1 - lit) · 0.8                           the ring's or dot's opacity; large: · 0.62
```

**The faces.** The one on top is a solid head with its eyes and mouth cut out. [burner-faces.svg](design/icons/burner-faces.svg) holds the six heads and the ring, each in a head of radius 1. The large drawing gives the other faces their own features too, and joins them with a thin rim (`burner-large.svg`, and `wheelAt` in the approved page).

**Busy.** One face at a time. Every 1.5 s the next face comes to the top: it moves for the first 0.8 s, easing in and out, then holds. The page's "smooth" option isn't used.

**Stopping.** The wheel runs on to the next face and rests there, within 0.8 s.

## 4. Color

A tab has one tint, and the faded faces are that tint at 80%. At 80% every face passes 3:1 in both themes. At 60% they fell to 2.4:1 on the light bar.

| Bar | Tint | The active face, and Bot | The other faces |
|---|---|---|---|
| Dark, selected | #ED8FFF | 9.0:1 | 6.1:1 |
| Dark, not selected | #989898 | 6.6:1 | 4.6:1 |
| Light, selected | #C320D9 | 3.9:1 | 3.2:1 |
| Light, selected on iPhone | #A417B4 | 5.2:1 | 4.0:1 |
| Light, not selected | #4A4D52 | 7.1:1 | 4.4:1 |

- **No filled drawing for the selected tab.** The tint shows selection, and so does the system's own mark where it has one (Q-ICON-4).
- **The large drawing uses two colors:** the active face in the selected tab's tint, the rest in the text color. In one tint its 62% faces would fall under 3:1 on a light page.

## 5. When they move

An icon turns while work is happening, never just because something is switched on. That keeps DESIGN-UI.md's rule that movement means work.

| Icon | Turns while | Stays still for |
|---|---|---|
| Bot | an agent is Working, as DESIGN-UI.md's busy table defines it, on any of the person's devices | Waiting, Idle, Offline and Needs you |
| Burner | this device takes in a message, sends one, or unsubscribes from a sender | being the device that receives mail, a message waiting to go out, an unsubscribe waiting to be tried again, and anything its own screen already shows, such as making an address |

Bot's icon reads the same state as the dots on Bot's own screens, so the two can't disagree. An agent of another harness, such as Claude Code, counts too, while its status says working and is under 15 minutes old. So does a run sent to one, while that run works (Q-UI-100).

**One answer for five apps.** The sdk works it out once: `SidecarShellTab` gains `Working`, beside its badge. It stays true for at least a second, so short work still shows. One arriving message turns the wheel by one face.

**How late it can be.** Work on this device shows within about a second. An agent on another device writes its status at most once a minute, so there the icon can start or stop about a minute late.

**Reduced motion.** Nothing turns. Bot shows its busy drawing, level, so the fade alone tells. Burner doesn't change, and the word tells.

**In words.** The tab's accessible name gains the busy dot's word: "Bot, Working". It's read when the person reaches the tab, not announced at each change.

**Needs you.** It moves nothing. Bot's tab has the platform's own badge without a number, a dot, while an agent waits for the person (`SidecarShellTab.NeedsYou`; DESIGN-UI.md Q-UI-12), whether the icon turns or not, and its accessible name gains "Needs you". The dot is as late as the motion is.

**Out of sight.** Nothing is drawn while the app is hidden.

## 6. On each platform

### iPhone and iPad

The system draws the tab bar, so the app can't turn a view inside it. It can hand the tab an animated image, which the system then plays by itself. We tested that in simulators, with a small app that has the five tabs:

| iOS | What an animated image in `.tabItem` does | The app's processor use |
|---|---|---|
| 18.5, 26.0, 26.5 and 27.2 | turns, also while selected and through a badge change | 0.1 to 0.2%, no more than a still icon |
| 17.2 | shows its first picture and doesn't move | 0.2% |

![The moving icons in iPhone's own tab bar at three moments, and in iPhone Duo's side bar at two](design/icons/iphone.png)

- **Starting and stopping is clean** on the four that move. The loop starts at its first picture, nothing blinks, and a change timed for a resting place lands exactly there.
- **iPhone Duo** puts the bar down the side and shows icons without titles. Both icons move there too, and nothing is clipped (27.2).
- **iPad** shows titles without icons in the bar at the top, so there's nothing to move (27.2). The dots on Bot's own screens still tell.
- **Where the image doesn't play,** the person sees the faded spiral standing level, or the wheel at rest, as with reduced motion (Q-ICON-5). The app supports iOS 16 and up.
- **Don't swap pictures from the app instead.** At 15 a second that took 14% of a processor on 27.2 and 9% on 17.2.

Not tested: a real iPhone, and iPhone Duo's other display.

### The other apps

Each draws its own icon, so it can turn a view. Turning a finished picture is cheap everywhere. The web's drawing passed our checks in the Chromium, Firefox and WebKit engines. The rest is a starting point we haven't tested.

| App | Bot | Burner | Where it already reads reduced motion |
|---|---|---|---|
| Mac | `bot-busy.png` as a template image, with `rotationEffect` | the faces' paths in a `Canvas` | `accessibilityReduceMotion` |
| Android | `bot-busy`, tinted, with `graphicsLayer { rotationZ }` | the faces' paths in a `Canvas` | `rememberReducedMotion()` |
| Web | `bot-busy.png` as a CSS mask, with a `transform` | inline SVG, as the page's `BurnerIcon` does it | `prefers-reduced-motion` |
| Linux | `bot-busy.png`, turned on the frame clock | the faces' paths, on the frame clock | the one check in `UrMotion.hpp` |
| Windows | `bot-busy.png` as a one-color bitmap, with a rotation | the faces' paths | `UISettings().AnimationsEnabled()` |

On the web nothing can move yet. The page's sdk has no sidecar core, so it knows of no work (sdk/sidecar_shell_owner_js.go). Its icons stay still until that lands.

## 7. The files

All are in [design/icons/](design/icons/). The drawings are white on clear, to be tinted, like the apps' own tab icons.

| File | What it is |
|---|---|
| [index.html](design/icons/index.html) | the approved page. Its code above the line "Page:" draws both icons by itself |
| [bot.svg](design/icons/bot.svg), [bot-tiny.svg](design/icons/bot-tiny.svg), [bot-large.svg](design/icons/bot-large.svg) | Bot at rest, 32 units |
| [bot-busy.png](design/icons/bot-busy.png), [bot-tiny-busy.png](design/icons/bot-tiny-busy.png) | Bot busy, with its fade: 320 px for the 40-unit area. Turn it about its center |
| [burner.svg](design/icons/burner.svg), [burner-tiny.svg](design/icons/burner-tiny.svg), [burner-large.svg](design/icons/burner-large.svg) | Burner at rest, 32 units |
| [burner-faces.svg](design/icons/burner-faces.svg) | the six heads and the ring, for drawing a wheel that turns |
| [overview.png](design/icons/overview.png), [iphone.png](design/icons/iphone.png) | the two pictures above. The second is from the iOS 27.2 simulators |

The SVGs are fitted curves that stay within 0.05 units of the exact formula. Fill Burner's with the even-odd rule, or its eyes and mouths close up.

## What this changes in other documents

The mockups and DESIGN-UI.md have the new icons already. The rest change with the code.

| Document | Change |
|---|---|
| DESIGN-UI.md, "Indefinite" under Program progress and activity, and Q-UI-89 | **Done 2026-12-24.** "Only the busy dot moves" becomes "Only the busy dot and the Bot and Burner tab icons move". The rule that movement means work stays |
| DESIGN-UI.md, Tabs | **Done 2026-12-24.** It names the two icons and points here |
| design/mocks/ui-app.html and ui-site.html | **Done 2026-12-23.** Bot turns wherever a screen shows an agent at work: T5, T6, T8 and T32 answered in the app, and ur.io's Bot page and web app. Burner rests throughout, because no screen shows mail moving. "Burn address" keeps its flame, which means burning there |
| mmm/DESIGNSTYLE.md, Navigation (:160) | Two tab icons may move while they work. These two have no filled drawing |

## Questions

The owner decided the first two on 2026-12-23. The rest follow from the approved mock or from rules we already have.

| Id | Question | Answer |
|---|---|---|
| Q-ICON-1 | What does "running in the background" mean for Burner? | **Decided 2026-12-23, as recommended:** "While mail moves (Recommended)". That's a message coming in, one going out, or an unsubscribe, which Block Wizard already calls "in the background" (B24). If it meant "switched on to receive mail", the wheel would never stop on a device that receives mail, and would say nothing |
| Q-ICON-2 | A third, tiny drawing for plain screens? | **Decided 2026-12-23, as recommended:** "Yes, use it (Recommended)". At 20 px on a 1x screen the small drawing's faces can't be made out. It's at the foot of the first picture |
| Q-ICON-3 | What makes Bot turn? | **Any agent Working, on any device.** The icon then always agrees with the dots inside the tab |
| Q-ICON-4 | A filled drawing for the selected tab? | **No.** Both are already solid shapes, and the tint shows selection |
| Q-ICON-5 | What about iOS versions that don't play the image? | **They stay still.** Moving them there would take a tenth of a processor for as long as Bot works |
| Q-ICON-6 | Does an icon show Needs you? | **No.** An agent can work and need the person at once, so it keeps its own mark (Q-UI-90) |
| Q-ICON-7 | Does very short work show? | **Yes,** for at least a second, or one face |

## Next

1. The implementer follows [ICON-HANDOFF.md](ICON-HANDOFF.md). Nothing waits on the owner.
2. The other documents change with the code.
