#!/usr/bin/env python3
"""Builds ../ui-products-slices.html: the products page's stack (../ui-products-stack.html) with a real app screen on
five of its slices, and each slice face on under it. The screens are ../slices/<key>.html, drawn with ../slices/kit.css.

    python3 design/mocks/tools/build_products_slices.py
"""
import pathlib
import re

MOCKS = pathlib.Path(__file__).resolve().parent.parent
# key: deck classes, the height the screen may use (to the deck's front row), its scale, number, slice, screen
SLICES = {
    'tee': ('szA cSeal', 625, 1.116, 'L5', 'TEE inference models', 'T1, Bot mid-run'),  # drawn for a 400 px plate
    'mail': ('szA cEnc', 658, 1.2, 'L4', 'Mail', 'B4, a Burner inbox'),
    'evs': ('szB cEnc', 682, 1.2, 'L3', 'EVS storage', 'T46, Which file?'),
    'sdk': ('szS sdkDeck', 716, 1.2, 'L2', 'Open source', 'the public repositories, drawn by repo_lines.py'),
    'route': ('szD cEnc', 714, 1.2, 'L1', 'IP routing', 'BR1, Bridge: by device'),
}
# The stack from the top (UI-118 to UI-120, UI-125): the models and mail come right under the app's own layers, and the
# private enclaves, the TLS edge and the harnesses are gone. ui-products-stack.html keeps the second pass's order.
ORDER = ['dialogs', 'drawer', 'canvas', 'tee', 'mail', 'evs', 'sdk', 'route']
GONE = ['encl', 'tls', 'harn']


def once(text, old, new):
    assert text.count(old) == 1, (text.count(old), old[:90])
    return text.replace(old, new)


def div_at(text, start):
    """The <div …>…</div> that starts at start."""
    depth = 0
    for m in re.finditer(r'<div[\s>]|</div>', text[start:]):
        depth += -1 if m.group() == '</div>' else 1
        if depth == 0:
            return text[start:start + m.end()]
    raise ValueError('an open div')


def reorder(page):
    """The second pass's stack in the new order, without the layers that left."""
    def part(kind, key):
        start = page.rindex('<div', 0, page.index(f'{kind}="{key}"'))
        return div_at(page, start)

    # the plates: three go, and two change size with their place
    for key in GONE:
        page = once(page, part('data-layer', key), '')
    old = part('data-layer', 'tee')
    new = once(old, 'szB cSeal', 'szA cSeal')
    new = once(new, '0 0 400 754', '0 0 372 730')
    new = once(new, 'stroke-dasharray="3 4">', 'stroke-dasharray="3 4" transform="translate(0 -24)">')
    new = re.sub(r'<circle cx="350" cy="704"[^>]*/>', '', new, count=1).replace('--y:682px', '--y:658px')
    page = once(page, old, new)
    old = part('data-layer', 'evs')
    new = once(old, 'szA cEnc', 'szB cEnc')
    new = once(new, '0 0 372 730', '0 0 400 754')
    new = once(new, 'font-size="12" letter-spacing="0.5">', 'font-size="12" letter-spacing="0.5" transform="translate(0 24)">')
    new = once(new, '<g data-cipher="evs"></g>', '<g transform="translate(0 24)"><g data-cipher="evs"></g></g>')
    new = re.sub(r'<circle cx="172" cy="692"[^>]*/>', '', new, count=1)
    page = once(page, old, new)

    # the callouts, in the order a phone lists them in
    cards = {key: part('data-cap', key) for key in (*GONE, 'tee', 'mail', 'evs')}
    first = page.index(cards['tls'])
    for card in cards.values():
        page = once(page, card, '')
    page = page[:first] + '\n        '.join(cards[key] for key in ('tee', 'mail', 'evs')) + page[first:]
    page = once(page, 'Encrypted, versioned storage for your files and repos, where servers hold only ciphertext.',
                'Search all of it in an instant. Files are linked to the conversations about them, so you can find one by what was said. All of it is fully encrypted: private to you, and accessible to all your devices, and the models and harnesses you choose.')
    page = page.replace('Private models run in sealed hardware from verified sellers that compete on price; local models are free.',
                        'Private models run in sealed hardware from verified sellers that compete on price. Local models are included, free, and fully run the app’s sandboxes on your own device.')
    page = once(page, '<h3 data-draft>Private models, verified</h3>', '<h3 data-draft>Private models</h3>')
    page = once(page, '<h3 data-draft>Your files, encrypted</h3>', '<h3 data-draft>Quickly use your data</h3>')
    page = once(page, '<h3 data-draft>Your own private network</h3>', '<h3 data-draft>Your own private cloud</h3>')
    page = once(page, 'Privacy with no bounds. Your own private network: this phone', 'Privacy with no bounds. Your own private cloud: this phone')
    page = once(page, '<h1 class="heroHeading">Privacy Super App</h1>', '<h1 class="heroHeading">Post-AI Privacy</h1>')
    page = once(page, 'Every device, every agent, one network: each has its own private address, and the links between them are encrypted.',
                'Simple to use and scales with you. Your devices, enclaves, remote harnesses and TLS endpoints, working as one. Each one is a private island with its own address, and every link between them is encrypted.')
    page = once(page, '<h3>Every option, in daylight</h3>', '<h3>Fully auditable and safe</h3>')
    page = once(page, '<h3>Routing is a choice</h3>', '<h3>Flexible routing options</h3>')
    page = once(page, 'Provider, connection mode (Auto, Web, or Streaming), fixed IP, strong anonymization, post-quantum encryption. Every knob the SDK offers, on the first screen instead of buried in an advanced menu.',
                'Tap Connect and it picks the best route for you. Or choose the provider, the mode, a fixed IP, strong anonymization and post-quantum encryption yourself. A team shares one network, with its own rules.')
    page = once(page, 'Each control in the drawer opens a real screen: browse locations as colored dots (never flags), read your live DNS posture, watch remote and blocked traffic, and see exactly what your plan meters.',
                'A network that encrypts your device’s data end to end across it, and hides who you are from the sites you visit, anywhere in the world. Security rules, on by default, stop what causes problems: bulk mail, torrents and connections to known malware. All of it is open for anyone to audit.')
    page = once(page, '<h3>Watch it assemble</h3>', '<h3>Trustless model based on encryption</h3>')
    page = once(page, 'Every dot is a real provider being evaluated for your connection: pale while testing, green when added, coral when rejected. You watch the grid form instead of staring at a spinner.',
                'You don’t have to trust us. By default, the app seals your traffic to the providers that carry it, so our servers can’t read it. Every dot is a real provider: pale while testing, green when added, coral when rejected.')
    page = once(page, 'OPEN CORE', 'OPEN SOURCE')
    # the SDK's board makes room for the repositories (UI-137): of its drawing, only the shape the beam borrows stays
    old = part('data-layer', 'sdk')
    svg = old[old.index('<svg viewBox="0 0 300 660"'):old.index('</svg>', old.index('<svg viewBox="0 0 300 660"')) + len('</svg>')]
    new = once(old, svg, '<svg viewBox="0 0 300 660" aria-hidden="true">' + re.search(r'<defs>[\s\S]*?</defs>', svg).group() + '</svg>')
    new = once(new, '<span>github.com/urnetwork/sdk</span><span>SAME LIB IN EVERY APP</span>', '<span>github.com/urnetwork</span><span>ONE SDK IN EVERY APP</span>')
    new = once(new, 'UR-SDK · OPEN SOURCE', 'OPEN SOURCE')
    page = once(page, old, new)
    page = once(page, '<h3>Open to the metal</h3>', '<h3>100% open source and encrypted</h3>')
    page = once(page, 'Underneath, every layer above runs on the open-source SDK: the same engine in every app, free for anyone to read, audit, or embed. No private protocol, no sealed core.',
                'Every layer runs on the same open-source SDK, free for anyone to read, audit or embed. Everything you store has full post-quantum encryption, and only you hold the keys. <a href="https://ur.io/audit" target="_blank" rel="noopener noreferrer" style="color:#a4c4f4">Audited by Cure53, November 2026</a>')
    page = once(page, '<div class="dnote">ciphertext only</div>', '<div class="dnote">fully encrypted</div>')

    # the numbers, from the bottom
    for i, key in enumerate(ORDER):
        number = f'L{len(ORDER) - i}'
        old = part('data-cap', key)
        page = once(page, old, re.sub(r'(class="capnum">)L\d+', rf'\g<1>{number}', old, count=1))
        old = part('data-layer', key)
        page = once(page, old, re.sub(r'(class="dlabel"><b>)L\d+', rf'\g<1>{number}', old, count=1))

    # the engine: its layers, the gaps over them, and what named a deck that moved
    rail = {key: 'right' if i % 2 else 'left' for i, key in enumerate(ORDER)}
    rows = ''.join(f'    {{ key: "{key}", z0: {-22 - 5 * i}, sub: [0.25, 1], rail: "{rail[key]}" }},\n' for i, key in enumerate(ORDER[3:]))
    for key in ORDER[:3]:
        page, n = re.subn(rf'(\{{ key: "{key}", z0: .*?rail: )"right"', rf'\g<1>"{rail[key]}"', page, count=1)
        assert n == 1, key
    start = page.index('    { key: "tls", z0:')
    end = page.index('  ];', start)
    page = page[:start] + rows + page[end:]
    page = once(page, 'tee: { closed: 58,', 'tee: { closed: 64,')
    page = once(page, 'mail: { closed: 46,', 'mail: { closed: 50,')
    for key in GONE:
        page, n = re.subn(rf'\n    {key}: \{{ closed:[^\n]*', '', page, count=1)
        assert n == 1, key
    page = once(page, '{ burner: ["mail", "encl"], bot: ["harn", "encl", "tee"] }', '{ burner: ["mail"], bot: ["tee"] }')
    page = once(page, '(k === "tls" ? 0 :', '(k === DECKS[0] ? 0 :')
    page = re.sub(r'\n    const bhE = [^\n]*', '', page, count=1)
    page = re.sub(r'\n    layerEl\.encl\.style[^\n]*', '', page, count=1)
    # the sealed lines ran to the enclaves and the harnesses
    for name in ('model', 'agents', 'mail'):
        page = re.sub(rf'\n    setConduit\(conduits\.{name},[^\n]*', '', page, count=1)
        page = re.sub(rf'\n *<i class="conduit" data-c="{name}"[^\n]*', '', page, count=1)
    # the span beside the stack: dotted past the models alone, which run on other people's hardware
    page = once(page, 'const s1 = (TL.evs.y + TL.encl.y) / 2;', 'const s1 = TL.tee.y - 12;')
    page = once(page, 'const s2 = (TL.tee.y + TL.harn.y) / 2;', 'const s2 = (TL.tee.y + TL.mail.y) / 2;')
    page = once(page, 'const cross = [top - 16, A.pline.y, A.tls.y, A.mail.y, A.evs.y, A.sdk.y, A.route.y];',
                'const cross = [top - 16, A.dialogs.y, A.canvas.y, A.mail.y, A.sdk.y, bot].sort((p, q) => p - q);')
    page = islands(page)
    page = horizon(page)
    page = left_to_right(page, part)

    # the phone's tab bar gets the approved icons (DESIGN-ICON.md)
    for name in ('burner', 'bot'):
        paths = ''.join(re.findall(r'<path[^>]*/>', (MOCKS.parent / 'icons' / f'{name}.svg').read_text()))
        page = re.sub(rf"\n    {name}: '<g[^\n]*", lambda _: f"\n    {name}: '<g fill=\"currentColor\" fill-rule=\"evenodd\" stroke=\"none\">{paths}</g>',", page, count=1)
    return page


def islands(page):
    """The privacy line at the very foot of the stack, fully round each device, and the links between them (UI-132, UI-133)."""
    # the labels' backing, no wider than their words
    page = once(page, '(name.length + addr.length + 1) * 8.8, under.length * 6.6) + 20;', '(name.length + addr.length + 1) * 7.4, under.length * 6.2) + 14;')
    # "This phone" hangs from the plate's near corner; where that is over the laptop or the home server, centre it between the two
    page = once(page, 'const b = anchorPoint(layerEl.route.querySelector("[data-anch-bl]"));\n      out += label(',
                'const b = anchorPoint(layerEl.route.querySelector("[data-anch-bl]"));\n'
                '      const lap = satEl.laptop.querySelector(".satPlate").getBoundingClientRect(), srv = satEl.server.querySelector(".satPlate").getBoundingClientRect(), half = (BASE.name.length + BASE.addr.length + 1) * 3.7 + 7;\n'
                '      if (b.y + 25 < lap.bottom - rr.top && b.y + 67 > lap.top - rr.top && (b.x - half < lap.right - rr.left || b.x + half > srv.left - rr.left)) b.x = (lap.right + srv.left) / 2 - rr.left;\n'
                '      out += label(')
    page = once(page, '<div class="membrane"><b class="anch anchTL" data-anch-pline></b></div>', '')
    page = once(page, '              <!-- the privacy line, where it starts: a dashed ring around this device, just under the phone -->\n', '')
    page = once(page, '                <!-- the person\'s other devices:', '                <!-- the privacy line: a ring round this device, under everything in it -->\n'
                '                <div class="membrane"><b class="anch" data-anch-pline style="left:3px;top:58px"></b></div>\n                <!-- the person\'s other devices:')
    page = re.sub(r'\n    membrane\.style\.transform = [^\n]*', '', page, count=1)
    page = once(page, 'membrane.style.opacity = es.tls.toFixed(3);', 'membrane.style.opacity = es.route.toFixed(3);')
    page = once(page, "    // the privacy line starts as a dashed ring around this device, just under the phone\n", '')
    page = once(page, "// the phone's body, its shell and the ring under it go with the phone", "// the phone's body and its shell go with the phone")
    start = page.index('.membrane {')
    page = page[:start] + """.membrane {
  position: absolute; inset: -17px; transform: translateZ(-2px);
  border: 2.5px dashed rgba(135, 251, 103, 0.95); border-radius: 66px; background: rgba(135, 251, 103, 0.05);
  box-shadow: 0 0 34px rgba(135, 251, 103, 0.16); pointer-events: none;
}""" + page[page.index('}', start) + 1:]
    page = once(page, 'one around\n   this device, just under the phone, and one around each of the other devices at the bottom.',
                'one around\n   each device, this one\'s at the foot of the stack, under everything in it.')
    page = once(page, 'inset: -9px; border: 1.5px dashed rgba(135, 251, 103, 0.9); border-radius: 25px; }',
                'inset: -15px; border: 2.5px dashed rgba(135, 251, 103, 0.95); border-radius: 32px; box-shadow: 0 0 26px rgba(135, 251, 103, 0.2), inset 0 0 14px rgba(135, 251, 103, 0.1); }')
    page = once(page, 'with its ring 9 outside', 'with its ring 15 outside')
    page = once(page, 'x0 = Math.min(x0, u - 104); x1 = Math.max(x1, u + 104);', 'x0 = Math.min(x0, u - 110); x1 = Math.max(x1, u + 110);')
    page = once(page, 'y0 = Math.min(y0, v - 80); y1 = Math.max(y1, v + 80);', 'y0 = Math.min(y0, v - 86); y1 = Math.max(y1, v + 86);')
    page = once(page, 'r.bottom - rr.top + 20, S.name', 'r.bottom - rr.top + 27, S.name')
    page = once(page, 'label(b.x, b.y + 30, BASE', 'label(b.x, b.y + 40, BASE')
    page = once(page, 'y="${(b.y + 50).toFixed(1)}"', 'y="${(b.y + 60).toFixed(1)}"')
    # the services the visitors' links reach
    page = once(page, 'fill="#d9d9d9">your.name</text>', 'fill="#d9d9d9">myapi</text>')
    page = once(page, 'width="64" height="24" rx="4" fill="#181818" stroke="rgba(248,248,248,0.34)"/><text x="58" y="92" fill="#d9d9d9">indexer</text>',
                'width="52" height="24" rx="4" fill="#181818" stroke="rgba(248,248,248,0.34)"/><text x="58" y="92" fill="#d9d9d9">myapp</text>')
    # a link is a sealed tube with a lock on it
    page = once(page, '.link { fill: none;', '.tube { fill: none; stroke: rgba(135, 251, 103, 0.2); stroke-width: 15; stroke-linecap: round; }\n.link { fill: none;')
    page = once(page, 'out += `<path class="link" d="M${A.x.toFixed(1)} ${A.y.toFixed(1)} L${B.x.toFixed(1)} ${B.y.toFixed(1)}"/>`;',
                'const d = `M${A.x.toFixed(1)} ${A.y.toFixed(1)} L${B.x.toFixed(1)} ${B.y.toFixed(1)}`;\n'
                '      out += `<path class="tube" d="${d}"/><path class="link" d="${d}"/>`;')
    page = once(page, 'for (const tt of [0.36, 0.5, 0.64])', 'const mid = a === "base" ? { server: 0.76, enclave: 0.8 }[b] || 0.66 : b === "enclave" ? 0.38 : 0.5; // the stack stands on the near half\n      for (const tt of [mid - 0.14, mid + 0.14])')
    page = once(page, 'fill="rgba(99,139,252,0.75)"/>`;\n    }\n    linksG', 'fill="rgba(99,139,252,0.75)"/>`;\n'
                '      out += `<g transform="translate(${lerp(A.x, B.x, mid).toFixed(1)} ${lerp(A.y, B.y, mid).toFixed(1)})"><circle r="21" fill="#101010" stroke="#87fb67" stroke-width="2.5"/>` +\n'
                '        `<rect x="-9" y="-2" width="18" height="13" rx="2.5" fill="#87fb67"/><path d="M-5.5 -2 V-6 a5.5 5.5 0 0 1 11 0 V-2" fill="none" stroke="#87fb67" stroke-width="3"/></g>`;\n    }\n    linksG')

    # each device's own way out: from its ring to a country, in the app's color for it, sdk/color_hex.go (UI-147).
    # du, dv: from the device's middle, in object px, so that no link crosses another or a label.
    # Some leave through another of the person's devices, beside their link to it (UI-148)
    page = once(page, '  const BASE = { name: "THIS PHONE"', """  const EXITS = [
    { from: "desktop", du: 60, dv: -215, name: "NETHERLANDS", color: "#f56e48" },
    { from: "server", du: 240, dv: 112, name: "CANADA", color: "#449dd1" },
    { from: "enclave", du: 215, dv: -120, name: "AUSTRIA", color: "#ffcb68" },
  ];
  // visitors from the internet, to private devices at their names: TLS all the way in (UI-149 to UI-151).
  // at: the browser; in: where it meets the device's ring; both from the device's middle; lock: how far along its padlock is
  const INGRESS = [
    { to: "server", lock: 0.6, at: { du: 118, dv: 272 }, in: { du: 74, dv: 92 }, name: "myapi.bitprecipice.ur.network", role: "Your API · TLS ends on your server", glyph: "api" },
    { to: "desktop", lock: 0.42, at: { du: 78, dv: 332 }, in: { du: 98, dv: 80 }, name: "myapp.bitprecipice.ur.network", role: "Your app · TLS ends on your desktop", glyph: "app" },
  ];
  const INK = "#ff8fd0";
  const GLYPH = {
    api: '<path d="M-14 -9 q-9 0 -9 9 v4 q0 8 -8 8 q8 0 8 8 v4 q0 9 9 9 M14 -9 q9 0 9 9 v4 q0 8 8 8 q-8 0 -8 8 v4 q0 9 -9 9" stroke-width="4" stroke-linecap="round"/>',
    app: '<rect x="-48" y="-8" width="28" height="40" rx="4"/><rect x="-10" y="-8" width="58" height="17" rx="4"/><rect x="-10" y="18" width="58" height="14" rx="4"/>',
  };
  // side: how far beside the link; along: where the label stands
  const VIAS = [
    { from: "base", to: "desktop", side: 62, along: 0.56, name: "DESKTOP" },
    { from: "laptop", to: "server", side: 62, along: 0.5, name: "HOME SERVER" },
  ];
  const BASE = { name: "THIS PHONE\"""")
    page = once(page, '    linksG.innerHTML = out;\n  }', """    for (const X of EXITS) {
      const C = at[X.from], [hw, hh] = X.from === "base" ? [226, 406] : [110, 86]; // the ring's half sizes, the phone's as seen past its raised plate
      const t = Math.min(hw / Math.abs(X.du), hh / Math.abs(X.dv)); // where the link leaves the ring
      const k = X.from === "base" ? 1 : Math.max(spread, 0.8);
      const A = { x: C.x + X.du * t, y: C.y + X.dv * t }, B = { x: C.x + X.du * k, y: C.y + X.dv * k };
      const d = `M${A.x.toFixed(1)} ${A.y.toFixed(1)} L${B.x.toFixed(1)} ${B.y.toFixed(1)}`;
      out += `<path class="tube" d="${d}" style="stroke:${X.color};opacity:.28"/><path class="link" d="${d}" style="stroke:${X.color}"/>` +
        `<circle cx="${A.x.toFixed(1)}" cy="${A.y.toFixed(1)}" r="8" fill="#101010" stroke="#87fb67" stroke-width="3"/>` +
        `<circle cx="${B.x.toFixed(1)}" cy="${B.y.toFixed(1)}" r="26" fill="${X.color}" opacity=".22"/><circle data-exit="${X.from}" cx="${B.x.toFixed(1)}" cy="${B.y.toFixed(1)}" r="14" fill="${X.color}"/>`;
    }
    for (const V of VIAS) {
      const C = at[V.from], D = at[V.to], len = Math.hypot(D.x - C.x, D.y - C.y), n = { x: (D.x - C.x) / len, y: (D.y - C.y) / len };
      const s = n.x < 0 ? V.side : -V.side, q = { x: n.y * s, y: -n.x * s }; // the near side of the link
      // from a middle, beside the link, to that device's ring
      const edge = (P, m, hw, hh) => { const t = Math.min((Math.sign(m.x) * hw - q.x) / m.x, (Math.sign(m.y) * hh - q.y) / m.y); return { x: P.x + q.x + m.x * t, y: P.y + q.y + m.y * t }; };
      const A = V.from === "base" ? edge(C, n, 214, 394) : edge(C, n, 110, 86), B = edge(D, { x: -n.x, y: -n.y }, 118, 94);
      const d = `M${A.x.toFixed(1)} ${A.y.toFixed(1)} L${B.x.toFixed(1)} ${B.y.toFixed(1)}`, turn = (Math.atan2(n.y, n.x) * 180 / Math.PI).toFixed(1);
      out += `<path class="tube" d="${d}" style="stroke:#f8f8f8;opacity:.16"/><path class="link" d="${d}" style="stroke:#f8f8f8"/>` +
        `<circle cx="${A.x.toFixed(1)}" cy="${A.y.toFixed(1)}" r="8" fill="#101010" stroke="#87fb67" stroke-width="3"/>` +
        `<path d="M-20 -13 L4 0 L-20 13 Z" fill="#f8f8f8" transform="translate(${B.x.toFixed(1)} ${B.y.toFixed(1)}) rotate(${turn})"/>` +
        `<circle data-via="${V.from}" cx="${lerp(A.x, B.x, V.along).toFixed(1)}" cy="${lerp(A.y, B.y, V.along).toFixed(1)}" r="1" fill="none"/>`;
    }
    for (const I of INGRESS) {
      const C = at[I.to], c = INK, k = Math.max(spread, 0.8);
      const A = { x: C.x + I.at.du * k, y: C.y + I.at.dv * k }, B = { x: C.x + I.in.du, y: C.y + I.in.dv };
      const d = `M${A.x.toFixed(1)} ${A.y.toFixed(1)} L${B.x.toFixed(1)} ${B.y.toFixed(1)}`, turn = (Math.atan2(B.y - A.y, B.x - A.x) * 180 / Math.PI).toFixed(1);
      out += `<path class="tube" d="${d}" style="stroke:${c};opacity:.24"/><path class="link" d="${d}" style="stroke:${c}"/>` +
        `<path d="M-20 -13 L4 0 L-20 13 Z" fill="${c}" transform="translate(${B.x.toFixed(1)} ${B.y.toFixed(1)}) rotate(${turn})"/>` +
        `<g transform="translate(${lerp(A.x, B.x, I.lock).toFixed(1)} ${lerp(A.y, B.y, I.lock).toFixed(1)})"><circle r="21" fill="#101010" stroke="${c}" stroke-width="2.5"/>` +
        `<rect x="-9" y="-2" width="18" height="13" rx="2.5" fill="${c}"/><path d="M-5.5 -2 V-6 a5.5 5.5 0 0 1 11 0 V-2" fill="none" stroke="${c}" stroke-width="3"/></g>` +
        `<g data-ingress="${I.to}" transform="translate(${A.x.toFixed(1)} ${A.y.toFixed(1)}) scale(.72)" fill="none" stroke="${c}" stroke-width="3"><rect x="-62" y="-44" width="124" height="88" rx="10" fill="#141414"/><path d="M-62 -20 H62"/>` +
        `<rect x="-34" y="-37" width="86" height="10" rx="5" stroke-width="2"/><circle cx="-48" cy="-32" r="3.5" fill="${c}" stroke="none"/>${GLYPH[I.glyph]}</g>`;
    }
    linksG.innerHTML = out;
  }""")
    page = once(page, '      out += `<g opacity="${o}">`;\n      for (const S of SATS) {', """      out += `<g opacity="${o}">`;
      for (const X of EXITS) {
        const r = linksG.querySelector(`[data-exit="${X.from}"]`).getBoundingClientRect();
        const half = (X.name.length + 5) * 4.4 + 4; // the label stays on the page, and off its own link
        const x = clamp((r.left + r.right) / 2 - rr.left, half, rr.width - half), y = X.dv < -100 ? r.top - rr.top - 14 : r.bottom - rr.top + lerp(24, 18, lowered());
        out += `<text x="${x.toFixed(1)}" y="${y.toFixed(1)}" text-anchor="middle" font-family="PP NeueBit Bold, monospace" font-size="13.5" letter-spacing="1.2" fill="#989898" stroke="#101010" stroke-width="6" stroke-linejoin="round" paint-order="stroke">EXIT <tspan fill="#f8f8f8">${X.name}</tspan></text>`;
      }
      for (const V of VIAS) {
        const r = linksG.querySelector(`[data-via="${V.from}"]`).getBoundingClientRect(), slope = V.from === "base"; // beside a sloping line, under a level one
        out += `<text x="${(r.left - rr.left + (slope ? 12 : 0)).toFixed(1)}" y="${(r.top - rr.top + (slope ? 20 : 27)).toFixed(1)}" text-anchor="${slope ? "start" : "middle"}" font-family="PP NeueBit Bold, monospace" font-size="13.5" letter-spacing="1.2" fill="#989898" stroke="#101010" stroke-width="6" stroke-linejoin="round" paint-order="stroke">EXIT <tspan fill="#f8f8f8">${V.name}</tspan></text>`;
      }
      for (const I of INGRESS) {
        const r = linksG.querySelector(`[data-ingress="${I.to}"]`).getBoundingClientRect(), half = I.name.length * 4.2 + 6;
        const x = clamp((r.left + r.right) / 2 - rr.left, half, rr.width - half).toFixed(1), y = r.bottom - rr.top + 22;
        out += `<text x="${x}" y="${y.toFixed(1)}" text-anchor="middle" font-family="PP NeueBit Bold, monospace" font-size="15" letter-spacing=".8" fill="${INK}" stroke="#101010" stroke-width="6" stroke-linejoin="round" paint-order="stroke">${I.name}</text>` +
          `<text x="${x}" y="${(y + 18).toFixed(1)}" text-anchor="middle" font-family="PP Neue Montreal, Helvetica Neue, sans-serif" font-size="12.5" fill="#989898" stroke="#101010" stroke-width="6" stroke-linejoin="round" paint-order="stroke">${I.role}</text>`;
      }
      for (const S of SATS) {""")
    page = once(page, 'joined by encrypted links"', 'joined by encrypted links, and each with its own exit to the internet, in a country or through another of the devices. Visitors reach an API on the home server and an app on the desktop, each at its own name, by TLS that ends on that device"')

    # the same, drawn flat for phones
    def ringed(m):
        x, y, w, h = (int(v) for v in m.groups()[:4])
        rest = m.group(5).replace('stroke="#87fb67" stroke-dasharray="4 3"', 'stroke="rgba(248,248,248,0.3)"')
        return (f'<rect x="{x - 7}" y="{y - 7}" width="{w + 14}" height="{h + 14}" rx="15" fill="#101010" stroke="#87fb67" stroke-width="1.5" stroke-dasharray="4 3"/>'
                f'<rect x="{x}" y="{y}" width="{w}" height="{h}" rx="9"{rest}')
    start = page.index('<div class="netMini"')
    end = page.index('</svg>', start)
    flat, n = re.subn(r'<rect x="(\d+)" y="(\d+)" width="(\d+)" height="(\d+)" rx="9"([^>]*/>)', ringed, page[start:end])
    assert n == 5, n
    flat = once(flat, 'stroke-width="1.6" stroke-dasharray="6 5" opacity="0.9"', 'stroke-width="2.5" opacity="0.6"')
    flat = once(flat, 'ALL YOURS · ENCRYPTED LINKS · ONE NETWORK', 'PRIVATE ISLANDS · ENCRYPTED LINKS')
    ways = ((254, 27, 278, -26, 'NETHERLANDS', '#f56e48'),
            (86, 225, 62, 272, 'CANADA', '#449dd1'), (254, 225, 278, 272, 'AUSTRIA', '#ffcb68'))
    out = ''.join(f'<path d="M{x} {y} L{u} {v}" stroke="#101010" stroke-width="8"/><path d="M{x} {y} L{u} {v}" stroke="{c}" stroke-width="2.5" stroke-dasharray="6 4" fill="none"/>'
                  f'<circle cx="{x}" cy="{y}" r="3.6" fill="#101010" stroke="#87fb67" stroke-width="1.6"/>'
                  f'<circle cx="{u}" cy="{v}" r="12" fill="{c}" opacity=".22"/><circle cx="{u}" cy="{v}" r="6.5" fill="{c}"/>'
                  f'<text x="{min(u, 318)}" y="{v - 17 if v < 0 else v + 25}" text-anchor="middle" font-family="PP NeueBit Bold, monospace" font-size="11.5" letter-spacing="1" fill="#f8f8f8">{n}</text>'
                  for x, y, u, v, n, c in ways)
    # the phone leaves through the desktop, the laptop through the home server
    out += ''.join(f'<path d="{d}" stroke="#101010" stroke-width="8" fill="none"/><path d="{d}" stroke="#f8f8f8" stroke-width="2.5" stroke-dasharray="6 4" fill="none"/>'
                   f'<circle cx="{x}" cy="{y}" r="3.6" fill="#101010" stroke="#87fb67" stroke-width="1.6"/><path d="{tip}" fill="#f8f8f8"/>'
                   f'<text x="{tx}" y="{ty}" text-anchor="middle" font-family="PP NeueBit Bold, monospace" font-size="11.5" letter-spacing="1" fill="#f8f8f8">EXIT</text>'
                   for d, x, y, tip, tx, ty in (('M231 109 H284 V94', 231, 109, 'M278 95 L284 86 L290 95 Z', 304, 113), ('M60 85 V158', 60, 85, 'M54 157 L60 166 L66 157 Z', 38, 130)))
    out += ('<path d="M170 262 L134 232" stroke="#ff8fd0" stroke-width="2.5" stroke-dasharray="6 4" fill="none"/><path d="M128 227 L141 229 L133 238 Z" fill="#ff8fd0"/>'
            '<g transform="translate(170 274)" fill="none" stroke="#ff8fd0" stroke-width="1.6"><rect x="-17" y="-12" width="34" height="24" rx="4" fill="#141414"/><path d="M-17 -5 H17"/></g>'
            '<text x="170" y="307" text-anchor="middle" font-family="PP NeueBit Bold, monospace" font-size="12.5" letter-spacing=".4" fill="#ff8fd0">myapi.bitprecipice.ur.network</text>')
    out += ('<path d="M170 -4 L207 22" stroke="#101010" stroke-width="8"/><path d="M170 -4 L207 22" stroke="#ff8fd0" stroke-width="2.5" stroke-dasharray="6 4" fill="none"/><path d="M213 27 L200 25 L208 16 Z" fill="#ff8fd0"/>'
            '<g transform="translate(170 -12)" fill="none" stroke="#ff8fd0" stroke-width="1.6"><rect x="-17" y="-12" width="34" height="24" rx="4" fill="#141414"/><path d="M-17 -5 H17"/></g>'
            '<text x="150" y="-32" text-anchor="middle" font-family="PP NeueBit Bold, monospace" font-size="12.5" letter-spacing=".4" fill="#ff8fd0">myapp.bitprecipice.ur.network</text>')
    return page[:start] + flat + '<g data-exits>' + out + '</g>' + page[end:]


def horizon(page):
    """Once the network is open the page holds it, and scrolling on lowers the camera onto its plane, until it looks from the side
    over many more devices and harnesses, out to the horizon (UI-153, UI-154)."""
    # the hold: the row stands still for --hold of scroll once its stage's foot is at the window's
    page = once(page, '    <div class="stageRow" dir="ltr">\n', '    <div class="hold">\n    <div class="stageRow" dir="ltr">\n      <canvas class="far" aria-hidden="true"></canvas>\n')
    start = page.index('<div class="stageRow"')
    depth, at = 0, start
    for m in re.finditer(r'<div\b|</div>', page[start:]):
        depth += 1 if m.group(0) != '</div>' else -1
        if depth == 0:
            at = start + m.end()
            break
    page = page[:at] + '\n    </div>' + page[at:]
    page = once(page, '.stageRow { position: relative; margin-top: 4px; }', """.stageRow { position: sticky; top: var(--pin, 0px); margin-top: 4px; }
.hold::after { content: ""; display: block; height: var(--hold, 0px); }
.far { position: absolute; left: 50%; top: 0; transform: translateX(-50%); pointer-events: none; z-index: 0; }""")
    page = once(page, '  .sat, .mesh, .links { display: none; }\n', '  .sat, .mesh, .links, .far { display: none; }\n')
    page = once(page, '  let parX = 0, parZ = 0, parTX = 0, parTZ = 0;', """  let parX = 0, parZ = 0, parTX = 0, parTZ = 0;
  // The low camera the hold ends on: its tilt and turn in degrees (no turn, so that every island's edge is level with the horizon), its perspective and how far it stands back in object px, and,
  // in window heights, where the horizon is under the window's top and the phone under the horizon.
  const LOW = { rx: 72, rz: 0, d: 1200, back: 430, horizon: 0.13, base: 0.42, hold: 1.1, rate: 9 };
  const tiltHeld = Q.has("tilt") ? clamp(Number(Q.get("tilt")) || 0, 0, 1) : null; // ?tilt=0.5 holds it, for captures
  let tilt = tiltHeld ?? 0; // how far the hold has gone, 0 to 1
  let holdPx = 0, baseY0 = 0, tiltAt = 0;
  let cam = null; // this frame's camera, for the canvas
  const hold = $(".hold"), far = $(".far");
  const smooth = (t) => { t = clamp(t, 0, 1); return t * t * (3 - 2 * t); };
  const lowered = () => (isPhone() ? 0 : smooth(tilt) * easeOutCubic(open.route) * explodeOf(T));
  const heldBy = () => stageRow.getBoundingClientRect().top - hold.getBoundingClientRect().top - 4; // how far the row has been held back""")
    a = page.index('    const rx = lerp(58, 54, E) + parX;')
    b = page.index('  // every transform for the explode amount E', a)
    page = page[:a] + """    const e = lowered(), h = stage.clientHeight, vh = Math.min(window.innerHeight, h);
    const rx = lerp(lerp(58, 54, E), LOW.rx, e) + parX * (1 - 0.6 * e);
    const rz = lerp(lerp(-31, -25, E), LOW.rz, e) + parZ;
    const d = lerp(1900, LOW.d, e), back = LOW.back * e;
    object.style.transform = `translate3d(0, ${oy.toFixed(1)}px, ${(-back).toFixed(1)}px) rotateX(${rx.toFixed(3)}deg) rotateZ(${rz.toFixed(3)}deg)`;
    // The camera keeps its place over the phone: in the live component the open phone sits 190px under
    // the scene's top third (perspective-origin 50% 30% of 684). While a phone layer is selected the
    // vanishing point holds that place, so the phone is drawn as it is today; when a deck is selected
    // the eye follows it down (VP_DROP), or the decks would crowd under the phone. The vanishing point
    // moves with the object, so a shift moves the picture rigidly. Lowered, it puts the plane's horizon
    // just under the window's top instead.
    const drop = VP_DROP * E * (1 - phone);
    const sky = h - vh + LOW.horizon * vh; // px down the stage
    const low = 342 + (sky - h / 2) / sc + d / Math.tan((rx * Math.PI) / 180);
    const eye = lerp(205.2 + oy - 190 + drop, low, e);
    scene.style.perspective = `${d.toFixed(1)}px`;
    scene.style.perspectiveOrigin = `50% ${eye.toFixed(1)}px`;
    cam = { rx: (rx * Math.PI) / 180, rz: (rz * Math.PI) / 180, d, back, eye, oy, h, sky, e };
  }
""" + page[b:]
    # the lowered camera is anchored by the phone's place on the plane, not by the stack's top, which leaves by the window's
    page = once(page, '    const err = wantTop(E) - stackTop();\n    if (Math.abs(err) < 0.2) return;\n    oy += err / sc;\n    shift(E);\n  }', """    const e = lowered();
    if (!e) {
      const err = wantTop(E) - stackTop();
      if (Math.abs(err) < 0.2) return;
      oy += err / sc;
      shift(E);
      return;
    }
    const vh = Math.min(window.innerHeight, stage.clientHeight);
    const want = lerp(baseY0, stage.clientHeight - vh + (LOW.horizon + LOW.base) * vh, e);
    for (let i = 0; i < 4; i++) {
      const err = want - baseY();
      if (Math.abs(err) < 0.3) break;
      oy += err / (sc * 0.7);
      shift(E);
    }
  }
  const baseY = () => layerEl.route.querySelector("[data-anch-c]").getBoundingClientRect().top - stage.getBoundingClientRect().top;""")
    page = once(page, 'out += label((r.left + r.right) / 2 - rr.left, r.bottom - rr.top + 27, S.name, S.addr, S.role);', 'out += label((r.left + r.right) / 2 - rr.left, r.bottom - rr.top + lerp(27, 21, lowered()), S.name, S.addr, lowered() < 0.3 ? S.role : "");')
    page = once(page, '      out += label(b.x, b.y + 40, BASE.name', '      { const c = anchorPoint(layerEl.route.querySelector("[data-anch-c]")); b.x = lerp(b.x, c.x - 62, lowered()); }\n      out += label(b.x, b.y + 40, BASE.name')
    page = once(page, 'out += label(b.x, b.y + 40, BASE.name, BASE.addr, "", beamBox ? labels.beam : "");\n      if (beamBox) out', 'out += label(b.x, b.y + lerp(40, 30, lowered()), BASE.name, BASE.addr, "", beamBox && lowered() < 0.3 ? labels.beam : "");\n      if (beamBox && lowered() < 0.3) out')
    page = once(page, '          `<text x="${x}" y="${(y + 18).toFixed(1)}" text-anchor="middle"', '          (!isWide() && lowered() > 0.3 ? "" : `<text x="${x}" y="${(y + 18).toFixed(1)}" text-anchor="middle"')
    page = once(page, '${I.role}</text>`;', '${I.role}</text>`);')
    page = once(page, '(r.left - rr.left + (slope ? 12 : 0))', '(r.left - rr.left + (slope ? 12 - 26 * lowered() : 0))')
    # The islands lie on the plane their links are on, and as the camera comes down square to the horizon they spread to
    # places of their own for that view (LOWLY), their links with them
    page = once(page, 'translate3d(${(S.u * spread * reveal).toFixed(1)}px, ${(S.v * spread * reveal).toFixed(1)}px, 12px) scale(',
                'translate3d(${(satAt(S).u * reveal).toFixed(1)}px, ${(satAt(S).v * reveal).toFixed(1)}px, 0) scale(')
    page = once(page, '  // the encrypted links between the person\'s devices, on the mesh plane\n', """  // where each thing is in the low view: devices from the phone's middle, exits and visitors from their device's
  const LOWLY = {
    sat: { desktop: { u: -650, v: 90 }, laptop: { u: -350, v: 540 }, server: { u: 200, v: 655 }, enclave: { u: 600, v: 330 } },
    exit: { desktop: { du: -150, dv: -170 }, server: { du: 250, dv: -8 }, enclave: { du: 200, dv: -170 } },
    in: { server: { at: { du: 235, dv: 165 }, in: { du: 106, dv: 76 }, lock: 0.56 }, desktop: { at: { du: -110, dv: 300 }, in: { du: -92, dv: 82 }, lock: 0.5 } },
    lock: { "base-desktop": 0.56, "base-laptop": 0.76, "base-server": 0.72, "base-enclave": 0.58, "desktop-laptop": 0.55, "laptop-server": 0.5, "server-enclave": 0.5 },
  };
  const mix = (a, b, e) => Object.fromEntries(Object.keys(b).map((k) => [k, lerp(a[k], b[k], e)]));
  const satAt = (S) => { const p = mix(S, LOWLY.sat[S.key], lowered()); return { u: p.u * spread, v: p.v * spread }; };
  let linksE = -1; // the view the links were last drawn for
  // the encrypted links between the person's devices, on the mesh plane
""")
    page = once(page, 'at[S.key] = { x: MESH_O.x + S.u * spread, y: MESH_O.y + S.v * spread };\n', 'at[S.key] = { x: MESH_O.x + satAt(S).u, y: MESH_O.y + satAt(S).v };\n    const e = lowered();\n')
    page = once(page, 'const mid = a === "base" ? { server: 0.76, enclave: 0.8 }[b] || 0.66 : b === "enclave" ? 0.38 : 0.5;', 'const mid = lerp(a === "base" ? { server: 0.76, enclave: 0.8 }[b] || 0.66 : b === "enclave" ? 0.38 : 0.5, LOWLY.lock[`${a}-${b}`], e);')
    page = once(page, '    for (const X of EXITS) {\n      const C', '    for (const X0 of EXITS) {\n      const X = { ...X0, ...mix(X0, LOWLY.exit[X0.from], e) };\n      const C')
    page = once(page, '    for (const I of INGRESS) {\n      const C', '    for (const I0 of INGRESS) {\n      const L = LOWLY.in[I0.to], I = { ...I0, at: mix(I0.at, L.at, e), in: mix(I0.in, L.in, e), lock: lerp(I0.lock, L.lock, e) };\n      const C')
    page = once(page, '    linksG.innerHTML = out;', """    // moved in place, so that what flows along them doesn't start over
    const now = linksG.querySelectorAll("*"), next = document.createElementNS("http://www.w3.org/2000/svg", "g");
    next.innerHTML = out;
    const then = next.querySelectorAll("*");
    if (now.length !== then.length) linksG.innerHTML = out;
    else then.forEach((el, i) => { for (const { name, value } of el.attributes) if (now[i].getAttribute(name) !== value) now[i].setAttribute(name, value); });
    linksE = e;""")
    page = once(page, '    const E = explodeOf(T);\n    place(E);\n    anchor(E);\n', '    const E = explodeOf(T);\n    if (Math.abs(lowered() - linksE) > 0.0004) buildLinks();\n    place(E);\n    anchor(E);\n')
    # the beam belongs to the high view
    page = once(page, 'beam.style.setProperty("--bo", clamp((reveal - 0.08) / 0.4, 0, 1).toFixed(3));', 'beam.style.setProperty("--bo", (clamp((reveal - 0.08) / 0.4, 0, 1) * (1 - smooth(tilt * 6 * open.route))).toFixed(3));')
    page = once(page, '    mesh.style.opacity = reveal.toFixed(3);', '    mesh.style.opacity = (reveal * (1 - smooth(lowered() * 3))).toFixed(3);')
    page = once(page, '    layoutCallouts();\n    drawLeaders();\n  }\n  const pads', """    layoutCallouts();
    drawLeaders();
    drawFar(performance.now());
  }

  // ————— the horizon: many more devices and harnesses on the same plane, drawn by the same camera —————
  // a place on the plane, u and v in object px from the phone's middle, on the stage
  function project(u, v) {
    const { rx, rz, d, back, eye, oy, h } = cam;
    const x = u * Math.cos(rz) - v * Math.sin(rz), y = u * Math.sin(rz) + v * Math.cos(rz), z = farZ;
    const y2 = y * Math.cos(rx) - z * Math.sin(rx) + oy, z2 = y * Math.sin(rx) + z * Math.cos(rx) - back;
    const k = d / Math.max(60, d - z2);
    return { x: x * k * sc, y: (eye + (342 + y2 - eye) * k - 342) * sc + h / 2, k: k * sc };
  }
  let farZ = 0;
  const FAR_COLORS = ["#f56e48", "#449dd1", "#ffcb68", "#a864dc", "#cc3363", "#a4c4f4", "#7ee081"];
  const FAR = (() => {
    const rnd = mulberry32(42), rz = (LOW.rz * Math.PI) / 180, nodes = [], rows = [];
    const put = (a, D) => ({ u: a * Math.cos(rz) - D * Math.sin(rz), v: -a * Math.sin(rz) - D * Math.cos(rz), D, a });
    for (let D = 430, i = 0; D < 30000; D *= D < 2600 ? 1.27 : 1.21, i++) {
      const k = LOW.d / (LOW.d + LOW.back + 220 + 0.95 * D), half = 1000 / k, pitch = (D < 9000 ? 104 + 30 * rnd() : 62) / k;
      const row = [];
      for (let a = -half + pitch * rnd(); a < half; a += pitch * (0.75 + 0.5 * rnd())) {
        if (Math.abs(a) < 330 && D < 1100) continue; // the stack stands there
        const r = rnd();
        const n = put(a, D * (0.93 + 0.14 * rnd()));
        n.kind = r < 0.34 ? "harness" : r < 0.5 ? "laptop" : r < 0.62 ? "desktop" : r < 0.75 ? "server" : r < 0.86 ? "phone" : "enclave";
        n.dot = rnd() < 0.2 ? FAR_COLORS[Math.floor(rnd() * FAR_COLORS.length)] : null;
        n.s = rnd();
        row.push(n);
      }
      // each is linked to the nearest one of the row before it, and to its neighbour
      for (const [j, n] of row.entries()) {
        n.to = [];
        if (rows.length) n.to.push(rows[rows.length - 1].reduce((p, q) => (Math.abs(q.a - n.a) < Math.abs(p.a - n.a) ? q : p)));
        if (j && rnd() < 0.6) n.to.push(row[j - 1]);
      }
      rows.push(row); nodes.push(...row);
    }
    const names = ["Claude Code", "Codex", "Harness", "Gemini", "Grok", "Copilot"];
    nodes.filter((n) => n.kind === "harness" && n.D < 1300).forEach((n, i) => { n.name = names[i % names.length]; });
    return nodes.reverse(); // the furthest first
  })();
  // standing pictures, in a box 48 wide and 40 high whose foot is on the plane
  const FAR_ART = {
    harness: [["rect", -24, -38, 48, 36, 5], ["line", -24, -28, 24, -28], ["line", -15, -20, -8, -14, -15, -8], ["line", -3, -8, 9, -8]],
    laptop: [["rect", -18, -32, 36, 23, 3], ["line", -25, -3, 25, -3, 20, -9, -20, -9, -25, -3]],
    desktop: [["rect", -23, -38, 32, 23, 3], ["line", -7, -15, -7, -4], ["line", -14, -4, 0, -4], ["rect", 14, -38, 12, 34, 2]],
    server: [["rect", -20, -39, 40, 11, 2], ["rect", -20, -26, 40, 11, 2], ["rect", -20, -13, 40, 11, 2]],
    phone: [["rect", -10, -40, 20, 37, 5], ["line", -3, -8, 3, -8]],
    enclave: [["line", -20, -30, 0, -40, 20, -30, 20, -10, 0, 0, -20, -10, -20, -30, 0, -20, 20, -30], ["line", 0, -20, 0, 0]],
  };
  function drawFar(now) {
    const e = cam ? cam.e : 0;
    if (e < 0.01 || isPhone()) { if (far.width) { far.width = 0; far.height = 0; } return; }
    const W = root.clientWidth, H = stage.clientHeight, q = Math.min(1.5, window.devicePixelRatio || 1);
    const cw = Math.round(W * q), ch = Math.round(H * q);
    if (far.width !== cw || far.height !== ch) { far.width = cw; far.height = ch; far.style.width = `${W}px`; far.style.height = `${H}px`; }
    farZ = routeZ;
    const g = far.getContext("2d");
    g.setTransform(1, 0, 0, 1, 0, 0); g.clearRect(0, 0, cw, ch);
    const sr = stage.getBoundingClientRect(), rr = root.getBoundingClientRect();
    g.setTransform(q, 0, 0, q, (sr.left + sr.width / 2 - rr.left) * q, (sr.top - stageRow.getBoundingClientRect().top) * q);
    const near = smooth(e * 1.5);
    // the light on the horizon
    const sky = cam.eye - cam.d / Math.tan(cam.rx), sy = (sky - 342) * sc + cam.h / 2;
    if (sy > -200) {
      const gl = g.createLinearGradient(0, sy - 110, 0, sy + 170);
      gl.addColorStop(0, "rgba(99,139,252,0)"); gl.addColorStop(0.36, `rgba(99,139,252,${0.13 * near})`); gl.addColorStop(0.4, `rgba(135,251,103,${0.13 * near})`); gl.addColorStop(1, "rgba(135,251,103,0)");
      g.fillStyle = gl; g.fillRect(-W, sy - 110, 2 * W, 280);
    }
    // the floor's dots, sparser as they recede
    const c = Math.cos((LOW.rz * Math.PI) / 180), sn = Math.sin((LOW.rz * Math.PI) / 180);
    for (const [step, d0, d1] of [[52, -1000, 700], [104, 700, 2000], [208, 2000, 4600], [416, 4600, 9500]]) {
      for (let D = Math.ceil(d0 / step) * step; D < d1; D += step) {
        const p0 = project(-D * sn, -D * c); if (p0.y > H + 10) continue;
        const half = Math.min(W, 1700) / 2 / p0.k + step;
        g.fillStyle = `rgba(99,139,252,${(0.5 * near * clamp(1.05 - D / 9500, 0.12, 1)).toFixed(3)})`;
        const r = Math.max(0.55, 1.8 * p0.k);
        for (let a = -Math.ceil(half / step) * step; a <= half; a += step) { const p = project(a * c - D * sn, -a * sn - D * c); g.fillRect(p.x - r, p.y - r * 0.5, 2 * r, r); }
      }
    }
    // the devices and harnesses: the nearest rise first, the horizon last
    for (const n of FAR) {
      n.p = project(n.u, n.v);
      n.o = smooth((e - 0.12 - 0.4 * Math.min(1, n.D / 6000)) / 0.4) * clamp(1.08 - n.D / 10500, 0.42, 1);
    }
    g.lineCap = "round"; g.lineJoin = "round";
    for (const n of FAR) {
      if (n.o < 0.01 || Math.abs(n.p.x) > W) continue;
      for (const m of n.p.k < 0.06 ? [] : n.to) {
        g.strokeStyle = `rgba(135,251,103,${(0.34 * n.o).toFixed(3)})`; g.lineWidth = Math.max(0.6, 2.6 * n.p.k);
        g.beginPath(); g.moveTo(n.p.x, n.p.y); g.lineTo(m.p.x, m.p.y); g.stroke();
        const f = prefersReduced ? 0.5 : (now / 3200 + n.s) % 1; // what moves between them
        g.fillStyle = `rgba(164,196,244,${(0.9 * n.o).toFixed(3)})`; g.beginPath(); g.arc(lerp(n.p.x, m.p.x, f), lerp(n.p.y, m.p.y, f), Math.max(0.8, 4.4 * n.p.k), 0, 7); g.fill();
      }
    }
    for (const n of FAR) {
      if (n.o < 0.01 || Math.abs(n.p.x) > W) continue;
      const k = n.p.k, o = n.o;
      if (k < 0.075) { // too far to make out: a light
        g.fillStyle = n.dot || (n.s < 0.5 ? "#87fb67" : "#f8f8f8"); g.globalAlpha = o; g.fillRect(n.p.x - 1, n.p.y - 2, 2, 2); g.globalAlpha = 1;
        continue;
      }
      // its privacy ring, on the plane
      const R = [[-84, -66], [84, -66], [84, 66], [-84, 66]].map(([x, y]) => project(n.u + x, n.v + y));
      g.beginPath(); R.forEach((p, i) => (i ? g.lineTo(p.x, p.y) : g.moveTo(p.x, p.y))); g.closePath();
      g.fillStyle = `rgba(16,18,16,${(0.9 * o).toFixed(3)})`; g.fill();
      g.setLineDash(k > 0.22 ? [6 * k + 1, 4 * k + 1] : []); g.strokeStyle = `rgba(135,251,103,${(0.9 * o).toFixed(3)})`; g.lineWidth = Math.max(0.7, 2.4 * k); g.stroke(); g.setLineDash([]);
      // and the thing itself, standing in it
      const z = 1.75 * k, foot = n.p.y + 6 * k;
      g.save(); g.translate(n.p.x, foot); g.scale(z, z);
      g.lineWidth = Math.max(0.75 / z, 1.9); g.strokeStyle = n.kind === "enclave" ? `rgba(239,247,187,${o})` : `rgba(248,248,248,${o})`; g.fillStyle = `rgba(20,20,20,${o})`;
      for (const [t, ...v] of FAR_ART[n.kind]) {
        g.beginPath();
        if (t === "rect") { g.roundRect(v[0], v[1], v[2], v[3], v[4]); g.fill(); } else { for (let i = 0; i < v.length; i += 2) (i ? g.lineTo(v[i], v[i + 1]) : g.moveTo(v[i], v[i + 1])); }
        if (n.kind === "harness" && t === "line" && v.length === 6) { g.save(); g.strokeStyle = `rgba(135,251,103,${o})`; g.stroke(); g.restore(); } else g.stroke();
      }
      g.restore();
      if (n.dot) { g.fillStyle = n.dot; g.globalAlpha = o; g.beginPath(); g.arc(n.p.x + 62 * k, foot - 74 * k, Math.max(1.4, 9 * k), 0, 7); g.fill(); g.globalAlpha = 1; }
      if (n.name && k > 0.26) { g.font = `${Math.max(9, 25 * k).toFixed(1)}px "PP NeueBit Bold", monospace`; g.textAlign = "center"; g.lineWidth = 4; g.strokeStyle = `rgba(16,16,16,${o})`; g.strokeText(n.name, n.p.x, foot - 80 * k); g.fillStyle = `rgba(216,216,216,${o})`; g.fillText(n.name, n.p.x, foot - 80 * k); }
    }
  }
  const pads""")
    page = once(page, '    ground.style.opacity = String(0.75 + 0.25 * E);', '    routeZ = zs.route;\n    ground.style.opacity = String(0.75 + 0.25 * E);')
    page = once(page, '  let reveal = 0; // how far the network has opened', '  let reveal = 0; // how far the network has opened\n  let routeZ = 0; // the plane it lies on')
    page = once(page, '      el.classList.toggle("capHot", o > 0.5);', """      el.classList.toggle("capHot", o > 0.5);
      const out = isWide() && k !== "route" ? smooth(lowered() * 2) : 0;
      el.style.opacity = out ? (1 - out).toFixed(3) : "";
      el.style.visibility = out > 0.98 ? "hidden" : "";""")
    page = once(page, '    pline.classList.toggle("capOn", on);', """    pline.classList.toggle("capOn", on);
    const gone = isWide() ? smooth(lowered() * 2) : 0;
    pline.style.opacity = gone ? (1 - gone).toFixed(3) : "";""")
    page = once(page, '    const fade = clamp((E - 0.5) / 0.4, 0, 1);\n    for (const L of LAYERS) {\n      const k = L.key;', """    const high = 1 - smooth(lowered() * 2);
    let fade = clamp((E - 0.5) / 0.4, 0, 1);
    for (const L of LAYERS) {
      const k = L.key;
      if (k !== "route" && high < 0.02) continue;""")
    page = once(page, '${(0.3 * fade).toFixed(2)})`;', '${(0.3 * fade * high).toFixed(2)})`;')
    page = once(page, '    // the privacy line runs on from its rule in the rail to the ring under the phone\n    {', '    fade *= high;\n    // the privacy line runs on from its rule in the rail to the ring under the phone\n    if (high > 0.02) {')
    page = once(page, '    if (E > 0.85) {', '    if (E > 0.85 && high > 0.02) {')
    page = once(page, 'const col = "rgba(152, 152, 152, 0.55)";', 'const col = `rgba(152, 152, 152, ${(0.55 * high).toFixed(2)})`;')
    page = once(page, 'window.scrollTo({ top: window.scrollY + top - 96,', 'window.scrollTo({ top: window.scrollY + top - heldBy() - 96,')
    # the timeline ends where the hold begins
    page = once(page, '    const top = r.top + y;\n', '    const top = r.top + y - heldBy();\n')
    page = once(page, 'top + r.height - 0.92 * vh);', 'Math.min(top + r.height - (holdPx ? 1.02 : 0.92) * vh, holdPx ? top - 24 : Infinity));')
    page = once(page, '    if (dirty) { frame(); syncControls(); }\n    raf = dirty || animating ?', """    if (tiltHeld === null) {
      const at = holdPx ? clamp(heldBy() / (0.9 * holdPx), 0, 1) : 0;
      const d = at - tilt;
      if (Math.abs(d) > 0.0008) { tilt = Math.abs(d) < 0.002 ? at : tilt + d * (1 - Math.exp(-LOW.rate * dt)); if (open.route > 0.01) dirty = true; }
      // scrolling on into the hold takes the wheel back from a layer opened by hand
      if (!interacted && !pinned.size) tiltAt = at;
      else if (at < tiltAt) tiltAt = at;
      else if (at > tiltAt + 0.1 && !animating) { interacted = false; pinned = new Set(); dirty = true; }
    }
    if (dirty) { frame(); syncControls(); }
    const alive = lowered() > 0.02;
    if (alive && !dirty) drawFar(now);
    raf = dirty || animating || alive ?""")
    page = once(page, '    const keepPar = [parX, parZ];\n    parX = 0; parZ = 0;', '    const keepPar = [parX, parZ, tilt];\n    parX = 0; parZ = 0; tilt = 0;')
    page = once(page, '    buildBeam();\n    Object.assign(open, keepOpen);', """    buildBeam();
    baseY0 = baseY();
    // the hold: none for phones, whose network is a flat drawing, or where motion is reduced
    holdPx = isPhone() || prefersReduced ? 0 : Math.round(LOW.hold * window.innerHeight);
    hold.style.setProperty("--hold", `${holdPx}px`);
    const foot = stage.getBoundingClientRect().bottom - stageRow.getBoundingClientRect().top;
    stageRow.style.setProperty("--pin", `${Math.min(24, window.innerHeight - foot).toFixed(1)}px`);
    stageRow.style.position = holdPx ? "" : "relative";
    if (!holdPx) stageRow.style.setProperty("--pin", "0px");
    tilt = keepPar[2];
    Object.assign(open, keepOpen);""")
    return page


def left_to_right(page, part):
    """The callouts read left, right, left, right, from the top (UI-134), the privacy line last."""
    # one list, in the stack's order; a tablet lays it out in rows of two, a phone in one column
    start = page.index('<div class="capCol">')
    cards = [div_at(page, page.rindex('<div', 0, page.index(f'data-cap="{key}"'))) for key in ORDER]
    line = div_at(page, page.index('<div class="pline"'))
    end = page.index('<!-- phones: the same network, drawn flat')
    page = page[:start] + '\n      '.join([*cards, line]) + '\n\n      ' + page[end:]
    page = once(page, '.capCol, .rail { display: contents; }\n', '')
    page = once(page, '  .capCol, .rail { display: block; }\n', '')

    # each callout's leader starts on its own side of its layer
    right, both = '<i class="anch anchR" data-anch style="top:66%"></i>', '<i class="anch anchBR" data-anch></i>\n                <i class="anch anchTL" data-anch-tl></i>'
    page = once(page, right, right.replace('anchR', 'anchL').replace('66%', '22%'))
    page = once(page, '<i class="anch anchR" data-anch style="top:24%"></i>', '')
    page, n = re.subn(r'(<div class="dlg dlgLocations"[^>]*>)', r'\1<i class="anch" data-anch style="left:0;top:34px"></i>', page, count=1)
    assert n == 1
    for key in ('evs', 'route'):
        old = part_of(page, 'data-layer', key)
        page = once(page, old, once(old, '<i class="anch anchTL" data-anch></i>', both))
    page = once(page, "    const left = [{ el: pline, want: A.pline.y - 1, h: pline.offsetHeight }];\n    const right = [];\n", '')
    a = page.index('    for (const L of LAYERS) (L.rail === "left" ? left : right).push(')
    z = page.index('  }\n', a)
    page = page[:a] + """    // rows of two, the phone's order: a card keeps to its row, as near its own layer as the row lets it, so that
    // the eye goes left, right, then down a row
    const card = (el, y) => ({ el, want: y, h: el.offsetHeight });
    const cards = LAYERS.map((L) => card(capEl[L.key], A[L.key].y - TICK));
    const rows = [];
    for (let i = 0; i < cards.length; i += 2) {
      const [l, r] = [cards[i], cards[i + 1]];
      rows.push({ l, r, h: Math.max(l.h, r.h), want: i === 0 ? l.want : (l.want + r.want) / 2 });
    }
    const line = card(pline, A.pline.y - 1);
    rows.push({ l: line, h: line.h, want: line.want });
    stackCards(rows, 0, maxL);
    let ceil = Infinity;
    for (const row of rows.slice().reverse()) {
      row.top = Math.min(row.top, ceil - row.h, row.r ? maxR - row.r.h : Infinity);
      ceil = row.top - 5;
      for (const c of [row.l, row.r]) if (c) c.top = clamp(c.want, row.top, row.top + row.h - c.h);
    }
    for (const it of [...cards, line]) it.el.style.transform = `translateY(${it.top.toFixed(1)}px)`;
""" + page[z:]
    return page


def part_of(page, kind, key):
    return div_at(page, page.rindex('<div', 0, page.index(f'{kind}="{key}"')))


def without_picture(deck):
    """The deck without its abstract picture, keeping an empty group for what the stack's script fills by name."""
    start = deck.find('<g class="detail"')
    if start < 0:
        return deck
    depth = 0
    for m in re.finditer(r'<g[\s>]|</g>', deck[start:]):
        depth += -1 if m.group() == '</g>' else 1
        if depth == 0:
            end = start + m.end()
            break
    held = ''.join(f'<g {name}></g>' for name in re.findall(r'data-(?:cipher|dots)="[a-z]+"', deck[start:end]))
    return deck[:start] + held + deck[end:]


def main():
    page = (MOCKS / 'ui-products-stack.html').read_text()
    # the older mock's notes stay with it
    start = page.index('<details class="notes">')
    end = page.index('</details>', start) + len('</details>')
    page = reorder(page[:start] + '<!-- the slices, face on -->' + page[end:])
    symbols = ''.join(re.findall(r'<symbol[\s\S]*?</symbol>', (MOCKS / 'ui-app.html').read_text()))
    used = set()
    faces = ''
    for key, (deck_class, height, scale, num, name, screen) in SLICES.items():
        ui = (MOCKS / 'slices' / f'{key}.html').read_text()
        used |= set(re.findall(r'href="#(i-[a-z0-9-]+)"', ui))
        start = page.index(f'data-layer="{key}"')
        label = page.index('<div class="dlabel">', start)
        deck = without_picture(page[start:label]) + f'<div class="uiwrap" style="--uih:{height / scale:.0f}px;--ui-k:{scale}" aria-hidden="true">{ui}</div>'
        page = page[:start] + deck + page[label:]
        end = page.index('</div>', page.index('<div class="dnote">', start)) + len('</div>')
        front = page[start:end].replace('data-layer=', 'data-face=')
        faces += f'<figure><div class="deck {deck_class}" {front}</div></div><figcaption><b>{num} · {name}</b>{screen}</figcaption></figure>'
    symbols = ''.join(m for m in re.findall(r'<symbol[\s\S]*?</symbol>', symbols) if re.search(r'id="([^"]+)"', m).group(1) in used)
    css = (MOCKS / 'slices' / 'kit.css').read_text() + '''
.deck[data-layer="route"] [data-dots] { opacity: calc(1 - var(--d, 0)); }
.deck[data-face="route"] [data-dots] { display: none; }
.faces { background: #101010; padding: 40px 40px 72px; display: flex; flex-wrap: wrap; gap: 44px 32px; justify-content: center; align-items: flex-end; }
.faces .deck { position: relative; left: 0; top: 0; --d: 1; }
.faces figure { margin: 0; }
.faces figcaption { margin-top: 14px; color: #989898; font: 15px/1.45 "PP Neue Montreal", "Helvetica Neue", sans-serif; }
.faces figcaption b { display: block; color: #f8f8f8; font-weight: 500; }
.slicesNote { background: #101010; color: #989898; font: 15px/1.6 "PP Neue Montreal", "Helvetica Neue", sans-serif; padding: 56px 40px 0; text-align: center; }
'''
    page = page.replace('</style>', '</style>\n<style>\n' + css + '</style>', 1)
    page = re.sub(r'<title>.*?</title>', '<title>ur.io products: real screens on the stack (mockup, 2026-12-24)</title>', page, count=1)
    page = page.replace('<header class="hero">', f'<svg width="0" height="0" style="position:absolute" aria-hidden="true"><defs>{symbols}</defs></svg>\n<header class="hero">', 1)
    note = ('<p class="slicesNote">Each slice face on. The top three already draw the app. '
            'The design is entry 5 of DESIGN-THIRD-PASS.md.</p>')
    page = once(page, '<!-- the slices, face on -->', note + f'<section class="teardown faces">{faces}</section>')
    # the gallery borrows the stack's styles, not its script
    mount = 'document.querySelectorAll(".teardown")'
    assert page.count(mount) == 1
    page = page.replace(mount, 'document.querySelectorAll(".teardown:not(.faces)")')
    page = '\n'.join(line.rstrip() for line in page.split('\n'))
    (MOCKS / 'ui-products-slices.html').write_text(page)
    print('ui-products-slices.html', len(page) // 1024, 'KiB')


if __name__ == '__main__':
    main()
