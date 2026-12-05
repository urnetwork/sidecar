# Implementer note: sidecar, 2026-12-05

The work: sidecar, the end-to-end encrypted record of agent work. Its Harness gets more value from cheaper models.
The goal now is to build the newest Harness pieces (rg over EVS and the intent amplifiers) and ur.io's
"Get more from your AI" pages behind a minimal landing hero. HANDOFF.md maps the design, and each
*-HANDOFF.md file hands over one area. Where they disagree with DESIGN*.md, DESIGN*.md wins.

## Done, by branch
- sidecar `sidecar` (pushed): modes and the bench 8d6598e6, 7ef79a47, f062f908; amplifiers 3bf12f76 (CO-58 to 60); console
  84a16352 (CO-61 to 63); the focus 7cb389f4, 7681f546 (UI-37 to 43, FOCUS-*-HANDOFF.md); rg and intent 469afb5f (CO-64 to 66,
  RG-INTENT-*HANDOFF.md; design only, no Harness code yet). The integration test checkpoint is 16070137 to ca3c9938.
- mmm `site/minimal-hero-1204` 3dae19b1d and `site/ripple-heading-1205` b54624f14: both on main (3f566edf0, 58b5c2d56),
  approved by the owner. The outbound focus d7e496bd4 is on main as 410cd422f.
- mmm `site/own-ur-peace-1205` de088f781 (pushed, not merged): the heading reads "Privacy Rebuilt" in six languages, the
  badge is gone, the cap is back to 15vw, and the renderer is vivid at the top, with thinner outlines, the white, light
  blue, light yellow and magenta palette, and refraction (?refract=).

## Left, in order
1. The owner reviews de088f781 and picks the refraction length. Only the owner merges it to mmm main. Then refresh
   tests/hero-baseline (node tests/hero-scroll-parity.mjs --update) and FOCUS-SITE-HANDOFF.md, which describes the old hero.
2. Build ur.io/cli: DESIGN-UI.md "CLI page", mock w-cli in design/mocks/ui-site.html. The 10x and 5x points carry no
   numbers until the bench has measured them (Q-UI-109; SITE-7 checks this).
3. outbound: bring outbound/lib/deck.mjs to the new focus, then run `node build.mjs deck` (DECPLAN.html).
4. Harness M11: RG-INTENT-HANDOFF.md items 1, 1a, 2 to 7, 9 to 14 and 18, on AMPLIFIERS-HANDOFF.md items 9 and 18.
   M13a: items 8, 8a, 15 and 16. Item 17, the screens, follows each item's milestone.
5. Tests: INTEGRATION.md §10 FIND-3, FIND-4 (P0) and BOT-14 in server/sidecare2e (RG-INTENT-E2E-HANDOFF.md).

## Decided and open
- Decided: the headline is "Get more from your AI", never "API", and pages and emails stay minimal. No figure goes out
  before the bench measures it. Say "private inference in verified hardware", never call sidecar "audited", and never
  compare with competitors. `grep` is an alias of rg with grep's syntax, and search gets a regex mode. `ask_person`
  offers a recommended answer, and plan first works per prompt and per program.
- Open: Q-REPO-6 (Linux updates without apt or yum); HANDOFF.md §1's Q-SDK-7 and Q-BRIDGE-8 are now decided (215, 216, 484).
  Also open: a baseline for "10x value per API dollar", a definition of "deviations", mmm/outbound/PLAN.md §2's two
  owner items, and the hero's refraction length.

## Run and check
- sidecar: ./test.sh (merge cadence: race, testhooks, leak), then make check.
- ur.io: in mmm/ur.io/react, npm run dev. At 781 px and wider the heading is drawn as ripples; at 780 px and under it is
  plain. Then run node --test tests/locales.test.mjs (15/15 on de088f781) and node tests/hero-scroll-parity.mjs.

## Risks
- de088f781 is a snapshot taken while the renderer was still being tuned. Check the worktree before building on it.
- WebGL cost on weak desktops. Native speakers should check the five translations of "Privacy Rebuilt".
- rg must print the same with the index on and off, and every change must show in the next search (FIND-4).
