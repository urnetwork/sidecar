#!/usr/bin/env python3
"""Builds ../ui-products-slices.html: the products page's stack (../ui-products-stack.html) with a real app screen on
seven of its slices, and each slice face on under it. The screens are ../slices/<key>.html, drawn with ../slices/kit.css.

    python3 design/mocks/tools/build_products_slices.py
"""
import pathlib
import re

MOCKS = pathlib.Path(__file__).resolve().parent.parent
# key: deck classes, the height the screen may use (to the deck's front row), number, slice, screen
SLICES = {
    'tls': ('szA cEnc', 660, 'L8', 'TLS edge', 'BR2, Bridge: one device'),
    'mail': ('szA cEnc', 658, 'L7', 'Mail', 'B1, Burner home'),
    'evs': ('szA cEnc', 658, 'L6', 'EVS storage', 'T46, Which file?'),
    'encl': ('szB cSeal', 672, 'L5', 'Private enclaves', 'B11, Indexer status'),
    'tee': ('szB cSeal', 672, 'L4', 'TEE inference models', 'T1, Bot mid-run'),
    'harn': ('szC cYours', 652, 'L3', 'Connected harnesses', 'Attached sessions'),
    'route': ('szD cEnc', 714, 'L1', 'IP routing', 'BR1, Bridge: by device'),
}
SCALE = 1.2  # kit.css's .uiwrap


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
    symbols = ''.join(re.findall(r'<symbol[\s\S]*?</symbol>', (MOCKS / 'ui-app.html').read_text()))
    used = set()
    faces = ''
    for key, (deck_class, height, num, name, screen) in SLICES.items():
        ui = (MOCKS / 'slices' / f'{key}.html').read_text()
        used |= set(re.findall(r'href="#(i-[a-z0-9-]+)"', ui))
        start = page.index(f'data-layer="{key}"')
        label = page.index('<div class="dlabel">', start)
        deck = without_picture(page[start:label]) + f'<div class="uiwrap" style="--uih:{height / SCALE:.0f}px" aria-hidden="true">{ui}</div>'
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
    note = ('<p class="slicesNote">Each slice face on. L11, L10 and L9 already draw the app, and L2 is the SDK. '
            'The design is entry 5 of DESIGN-THIRD-PASS.md.</p>')
    # the older mock's notes stay with it
    start = page.index('<details class="notes">')
    end = page.index('</details>', start) + len('</details>')
    page = page[:start] + note + f'<section class="teardown faces">{faces}</section>' + page[end:]
    # the gallery borrows the stack's styles, not its script
    mount = 'document.querySelectorAll(".teardown")'
    assert page.count(mount) == 1
    page = page.replace(mount, 'document.querySelectorAll(".teardown:not(.faces)")')
    page = '\n'.join(line.rstrip() for line in page.split('\n'))
    (MOCKS / 'ui-products-slices.html').write_text(page)
    print('ui-products-slices.html', len(page) // 1024, 'KiB')


if __name__ == '__main__':
    main()
