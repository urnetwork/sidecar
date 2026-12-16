"""Build design/mocks/ui-products-final.html from the two source mocks.

  ui-products-compute.html  the gallery, the page template (header, hero, plans, tables, questions, footer)
  ui-products-stack.html    the stack: its styles, its section, its script and its notes

The stack takes the place of the compute mock's placeholder, inline. Its styles are scoped to its section
and its two width breaks become container queries, so each frame lays the stack out by its own width.
Neither source is changed. Run again after either changes.
"""
import re

import os
D = os.path.join(os.path.dirname(os.path.abspath(__file__)), '..') + os.sep
C = open(D + 'ui-products-compute.html').read()
S = open(D + 'ui-products-stack.html').read()


def cut(text, start, end, include_end=True):
    i = text.index(start)
    j = text.index(end, i)
    return text[i:(j + len(end)) if include_end else j]


def rep(text, a, b, count=1):
    assert a in text, "missing: " + a[:100]
    assert text.count(a) == count, ("count", text.count(a), a[:80])
    return text.replace(a, b)


# ---------------------------------------------------------------- the stack's parts
s_fonts = cut(S, '<style>', '</style>')  # the first block: the font faces
s_css = cut(S, '/* ═════════ Exploded Connect', '/* ————— design notes (mock only)', include_end=False)
s_symbols = cut(S, '<svg width="0" height="0" style="position:absolute" aria-hidden="true">', '</svg>')
s_section = cut(S, '<section class="teardown" id="stack">', '\n</section>')
s_notes = cut(S, '<details class="notes">', '</details>')
s_script = cut(S, '<script>', '</script>')
assert s_fonts.count('@font-face') >= 2 and 'NeueBit' in s_fonts


# ---------------------------------------------------------------- scope the stack's stylesheet
def split_selectors(prelude):
    parts, depth, cur = [], 0, ''
    for ch in prelude:
        if ch in '([':
            depth += 1
        elif ch in ')]':
            depth -= 1
        if ch == ',' and depth == 0:
            parts.append(cur)
            cur = ''
        else:
            cur += ch
    parts.append(cur)
    return [p.strip() for p in parts if p.strip()]


def scope(css, prefix='.teardown'):
    out, i, n = [], 0, len(css)
    while i < n:
        # whitespace and comments pass through
        m = re.compile(r'(\s+|/\*.*?\*/)+', re.S).match(css, i)
        if m:
            out.append(m.group(0))
            i = m.end()
            if i >= n:
                break
        j = css.index('{', i)
        prelude = css[i:j].strip()
        depth, k = 1, j + 1
        while depth:
            if css.startswith('/*', k):
                k = css.index('*/', k) + 2
                continue
            if css[k] == '{':
                depth += 1
            elif css[k] == '}':
                depth -= 1
            k += 1
        body = css[j + 1:k - 1]
        if prelude.startswith('@keyframes') or prelude.startswith('@font-face'):
            out.append(prelude + ' {' + body + '}')
        elif prelude.startswith('@'):
            # the two width breaks follow the frame; the rest (reduced motion, coarse pointers) stay media
            p = prelude
            p = p.replace('@media (max-width: 1199px)', '@container site (max-width: 1199px)')
            p = p.replace('@media (max-width: 719px)', '@container site (max-width: 719px)')
            assert 'max-width' not in p or p.startswith('@container'), p
            out.append(p + ' {' + scope(body, prefix) + '}')
        else:
            sels = [s if s.startswith(prefix) else prefix + ' ' + s for s in split_selectors(prelude)]
            out.append(', '.join(sels) + ' {' + body + '}')
        i = k
    return ''.join(out)


scoped = scope(s_css)
assert scoped.count('@container site') == 2, scoped.count('@container site')
assert '@media (max-width' not in scoped

# every custom property the stack reads must be set by the stack or by the page it sits in
used = set(re.findall(r'var\((--[a-z0-9-]+)', scoped))
defined = set(re.findall(r'(--[a-z0-9-]+)\s*:', scoped)) | set(re.findall(r'(--[a-z0-9-]+)\s*:', cut(C, '.site{', '}')))
set_by_script = {'--s', '--o', '--b', '--d', '--bh', '--up', '--dp', '--df', '--dg', '--bo', '--g', '--rise', '--dur', '--taper', '--i'}
missing = sorted(v for v in used - defined - set_by_script)
print('custom properties the stack reads and nothing sets:', missing)

# class names the stack uses that the page's stylesheet also styles (bare selectors only)
stack_classes = set(c for m in re.findall(r'class="([^"]+)"', s_section) for c in m.split())
page_css = cut(C, '/* ---------- the site, today', '</style>', include_end=False)
page_bare = set(re.findall(r'(?:^|[},]\s*)\.([a-zA-Z][\w-]*)', page_css, re.M))
print('class names both use:', sorted(stack_classes & page_bare))

# ---------------------------------------------------------------- the stack's section, for the template
section = s_section.replace('<section class="teardown" id="stack">', '<section class="teardown" data-part="stack">', 1)

# ---------------------------------------------------------------- the stack's notes, in the gallery's style
notes = s_notes
notes = notes[notes.index('</summary>') + len('</summary>'):notes.rindex('</details>')]
notes = notes.replace('<h2>', '<h3>').replace('</h2>', '</h3>')
notes = notes.replace('<span class="draft">draft</span>', '<span class="tag">Draft</span>')
notes = rep(notes, '<h3>What this is</h3>', '<h3>What the stack is</h3>')
notes = rep(notes, '''<p>The heading and its sentence are drawn the way <code>PageHero</code> draws them; on the page they stay <code>PageHero</code>'s, above the diagram.</p>''',
            '''<p>The heading and its sentence are the page's hero, above the diagram; the stack mock draws its own copy of them, this page does not.</p>''')

# ---------------------------------------------------------------- the page
out = C
out = rep(out, '<title>ur.io/products with compute plans (mockup, 2026-12-15)</title>',
          '<title>ur.io/products, final mock: the stack and the six plans (2026-12-15)</title>')
out = rep(out, '<meta name="description" content="Mockup of ur.io/products with the six plans in one lineup: Community, Pro, Compute Mini, Compute Pro, Compute Ultra and Team.">',
          '<meta name="description" content="Final mockup of ur.io/products: the Privacy Super App hero, the stack with sidecar\'s infrastructure, and the six plans, tables and questions.">')
out = rep(out, '''  Mockup for iteration, not final UI. Static: inline CSS, inline SVG, a few lines of vanilla JS that copy
  the one page template into each frame.''', '''  The products page in one mock. Built by a script from two source mocks, which stay as they are:
  ui-products-compute.html (the page: hero, plans, tables, questions) and ui-products-stack.html (the
  stack, which takes the place of the first one's placeholder, inline). Change a source and build again;
  do not edit this file by hand.
  Mockup for iteration, not final UI. Inline CSS, inline SVG, vanilla JS: a few lines copy the one page
  template into each frame, and the stack's own script runs once in each frame that shows it.''')

# fonts, styles, symbols
out = rep(out, '</style>\n<style>\n/* ---------- the gallery page (as ui-site.html) ---------- */',
          '</style>\n' + s_fonts + '\n<style>\n/* ---------- the gallery page (as ui-site.html) ---------- */')
extra_css = '''
<style>
/* ---------- the stack (ui-products-stack.html), scoped to its section; its two width breaks follow the
   frame's width, as the rest of the page's do ---------- */
.teardown button { cursor: pointer; border: none; background: none; font-family: inherit; }
''' + scoped + '''
/* the page around the stack: the beam rises behind the hero's words, and under the header */
.s-head { position: relative; z-index: 4; }
.s-hero { position: relative; z-index: 3; }
/* the notes take the stack mock's tables and code */
.notes h2.sub { margin-top: 44px; padding-top: 26px; border-top: 1px solid var(--g-rule); }
.notes table { border-collapse: collapse; margin: 0 0 14px; width: 100%; max-width: 900px; }
.notes th, .notes td { border-bottom: 1px solid var(--g-rule); padding: 7px 12px 7px 0; text-align: left; vertical-align: top; font-size: 13.5px; line-height: 1.5; color: var(--g-ink-2); }
.notes th { color: var(--g-ink); font-weight: 600; }
.notes code { font-family: ui-monospace, monospace; font-size: 12.5px; color: var(--g-ink); }
.notes em { color: var(--g-ink); }
.notes td a, .notes li a { text-decoration: underline; text-underline-offset: 3px; }
</style>
'''
i = out.index('</head>')
out = out[:i] + extra_css.lstrip('\n') + out[i:]
i = out.index('<div class="intro">')
out = out[:i] + '<!-- the stack\'s symbols: source marks, the status pip, the connect squircle -->\n' + s_symbols + '\n\n' + out[i:]

# the gallery's own words
out = rep(out, '<h1>Products, with<br>compute plans</h1>', '<h1>Products,<br>the final mock</h1>')
out = rep(out, '''The stack at the top of the page keeps its place and size as a placeholder; it is designed in ui-products-stack.html.</p>''',
          '''The stack at the top of the page is the working one: the phone teardown with sidecar's infrastructure under it, opening one layer at a time as the page scrolls, down to your own network and the beam.</p>''')
out = rep(out, '''Companions: ui-site.html (the earlier site mock, where Team comes from) and ui-products-stack.html.</p>''',
          '''Built from ui-products-compute.html (the page) and ui-products-stack.html (the stack), which both stay; ui-site.html is the earlier site mock, where Team comes from.</p>''')
out = rep(out, '''today's header and footer, the new hero, the stack's placeholder, the six plans''',
          '''today's header and footer, the new hero, the stack, the six plans''')
out = rep(out, '''<header><h2>Laptop width</h2><p>''', '''<header><h2>Laptop width</h2><p>The stack explodes as the frame scrolls into view, then gives its room to one layer at a time; click a layer or its callout to hold it open. ''')
out = rep(out, '''<header><h2>Phone width</h2><p>The same page at 390 px. ''', '''<header><h2>Phone width</h2><p>The same page at 390 px. The stack keeps its own stage, its callouts become a list whose rows open, and the network is drawn flat under the list, with the beam over it. ''')

# the template: the stack in the placeholder's place
placeholder = cut(out, '<div class="s-stack" data-part="stack"><div class="box">', '</div></div>')
out = rep(out, placeholder, section)

# the script: the stack's, then the frames', which mount a stack in each frame that has one
stack_js = s_script
stack_js = rep(stack_js, 'for (const el of document.querySelectorAll(".teardown")) mountStack(el, null);\n', '')
frames_js = cut(out, '<script>\n(function () {', '</script>')
new_frames_js = rep(frames_js, '    frame.appendChild(frag);', '''    frame.appendChild(frag);
    // the stack lays out by the frame's width, and its beam rises to the frame's top
    frame.querySelectorAll(".teardown").forEach(function (el) { mountStack(el, frame); });''')
out = rep(out, frames_js, stack_js + '\n' + new_frames_js)

# the notes: one section, the page's and then the stack's
out = rep(out, '''<section class="notes" id="notes">
<header><h2>Notes</h2></header>
''', '''<section class="notes" id="notes">
<header><h2>Notes</h2></header>
<p>This page joins two mocks. The page itself (hero, plans, the row under them, the comparison table, what credits buy, the plan questions) is ui-products-compute.html's, copy unchanged. The stack is ui-products-stack.html's, in the place the first one kept for it. Both files stay, and this one is built from them. <b>The decisions are recorded in DESIGN-SECOND-PASS.md, entry 23</b>: §48.12 holds the price list, and the entry's DESIGN-UI.md items 6 and 10 hold the page.</p>

<h2 class="sub">The page: plans, prices and tables</h2>
''')
out = rep(out, '''<p><b>The stack.</b> The exploded Connect teardown keeps its place under the hero and its height (the live stage is 780 px tall, 700 px under 1080 px wide, 580 px under 640 px). The box is a placeholder: the stack, extended with sidecar's infrastructure, is designed in ui-products-stack.html.</p>''',
          '''<p><b>The stack.</b> The exploded Connect teardown keeps its place under the hero, now extended with sidecar's infrastructure. It is taller than today's (1154 px at 1280 px wide, against a 780 px stage), and its notes are below, under "The stack".</p>''')
i = out.index('</section>\n\n<template id="page">')
out = out[:i] + '\n<h2 class="sub">The stack</h2>\n' + notes.strip('\n') + '\n' + out[i:]

open(D + 'ui-products-final.html', 'w').write(out)
print('written', len(out))
