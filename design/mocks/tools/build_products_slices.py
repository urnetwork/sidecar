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
    page = once(page, '<h3 data-draft>Your files, encrypted</h3>', '<h3 data-draft>Quickly use your data</h3>')
    page = once(page, '<h3 data-draft>Your own private network</h3>', '<h3 data-draft>Your own private cloud</h3>')
    page = once(page, 'Privacy with no bounds. Your own private network: this phone', 'Privacy with no bounds. Your own private cloud: this phone')
    page = once(page, '<h1 class="heroHeading">Privacy Super App</h1>', '<h1 class="heroHeading">Post-AI Privacy</h1>')
    page = once(page, 'Every device, every agent, one network: each has its own private address, and the links between them are encrypted.',
                'Your devices, enclaves, remote harnesses and TLS endpoints, working as one. Each one is a private island with its own address, and every link between them is encrypted.')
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
    linksG.innerHTML = out;
  }""")
    page = once(page, '      out += `<g opacity="${o}">`;\n      for (const S of SATS) {', """      out += `<g opacity="${o}">`;
      for (const X of EXITS) {
        const r = linksG.querySelector(`[data-exit="${X.from}"]`).getBoundingClientRect();
        const half = (X.name.length + 5) * 4.4 + 4; // the label stays on the page, and off its own link
        const x = clamp((r.left + r.right) / 2 - rr.left, half, rr.width - half), y = X.dv < -100 ? r.top - rr.top - 14 : r.bottom - rr.top + 24;
        out += `<text x="${x.toFixed(1)}" y="${y.toFixed(1)}" text-anchor="middle" font-family="PP NeueBit Bold, monospace" font-size="13.5" letter-spacing="1.2" fill="#989898" stroke="#101010" stroke-width="6" stroke-linejoin="round" paint-order="stroke">EXIT <tspan fill="#f8f8f8">${X.name}</tspan></text>`;
      }
      for (const V of VIAS) {
        const r = linksG.querySelector(`[data-via="${V.from}"]`).getBoundingClientRect(), slope = V.from === "base"; // beside a sloping line, under a level one
        out += `<text x="${(r.left - rr.left + (slope ? 12 : 0)).toFixed(1)}" y="${(r.top - rr.top + (slope ? 20 : 27)).toFixed(1)}" text-anchor="${slope ? "start" : "middle"}" font-family="PP NeueBit Bold, monospace" font-size="13.5" letter-spacing="1.2" fill="#989898" stroke="#101010" stroke-width="6" stroke-linejoin="round" paint-order="stroke">EXIT <tspan fill="#f8f8f8">${V.name}</tspan></text>`;
      }
      for (const S of SATS) {""")
    page = once(page, 'joined by encrypted links"', 'joined by encrypted links, and each with its own exit to the internet, in a country or through another of the devices"')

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
    return page[:start] + flat + '<g data-exits>' + out + '</g>' + page[end:]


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
