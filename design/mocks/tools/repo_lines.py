#!/usr/bin/env python3
"""Counts the lines in each public repository's main branch, with its latest commits' real additions and deletions, and
draws ../slices/sdk.html from them: the open source slice's repositories, as GitHub lists them, replaying those commits.

    python3 design/mocks/tools/repo_lines.py --count <folder with the checkouts>    count again, then draw
    python3 design/mocks/tools/repo_lines.py                                        draw from ../slices/repos.json

What is counted: every line of source, tests and comments included. Left out: generated code, other people's code kept
in the tree (third_party, vendor), test data, data files over 1 MB, and these mockups."""
import collections
import json
import pathlib
import re
import subprocess
import sys

SLICES = pathlib.Path(__file__).resolve().parent.parent / 'slices'
# the main ones by size, with the language and colour GitHub shows for each
REPOS = {'server': ('Go', '#00add8'), 'sidecar': ('Go', '#00add8'), 'connect': ('Go', '#00add8'), 'sdk': ('Go', '#00add8'),
         'android': ('Kotlin', '#a97bff'), 'windows': ('C++', '#f34b7d'), 'apple': ('Swift', '#f05138'), 'linux': ('C++', '#f34b7d')}
CODE = set('.go .kt .java .swift .ts .tsx .js .jsx .mjs .py .c .h .m .cs .cpp .hpp .sh .css .html .proto .sql .astro'.split())
SKIP = re.compile(r'(^|/)(vendor|third_party|node_modules|testdata|dist|build|generated|gen|design|research_notes|Pods)/|\.pb\.go$|_generated\.|\.min\.|\.gen\.')
STEPS = 3  # commits replayed for each repository
LOOP, GAP, FIRST = 27.0, 1.0, 1.2  # seconds: one round, between two commits, before the first


def git(root, repo, *args, **kw):
    return subprocess.run(['git', '-C', str(root / repo), *args], capture_output=True, check=True, **kw).stdout


def counted(name, size=0):
    return pathlib.Path(name).suffix in CODE and not SKIP.search(name) and size <= 1_000_000


def count(root):
    found = {'counted': subprocess.run(['date', '+%Y-%m-%d'], capture_output=True, text=True).stdout.strip(), 'repos': {}}
    for repo in REPOS:
        names, big = [], set()
        for row in git(root, repo, 'ls-tree', '-r', '-l', 'origin/main').decode().splitlines():
            head, name = row.split('\t', 1)
            size = head.split()[3]
            if size == '-' or int(size) > 1_000_000:
                big.add(name)
            elif counted(name):
                names.append(name)
        out = git(root, repo, 'cat-file', '--batch', input='\n'.join(f'origin/main:{n}' for n in names).encode() + b'\n')
        lines = at = 0
        for _ in names:
            end = out.index(b'\n', at)
            size = int(out[at:end].split()[2])
            lines += out[end + 1:end + 1 + size].count(b'\n')
            at = end + size + 2
        commits = []
        for block in git(root, repo, 'log', 'origin/main', '--first-parent', '-m', '--no-renames', '-80', '--format=@%h', '--numstat').decode().split('@')[1:]:
            head, *rows = block.strip().split('\n')
            plus = minus = 0
            for row in rows:
                part = row.split('\t')
                if len(part) == 3 and part[0] != '-' and counted(part[2]) and part[2] not in big:
                    plus, minus = plus + int(part[0]), minus + int(part[1])
            if plus - minus > 20:  # one that a reader sees grow
                commits.append([head, plus, minus])
            if len(commits) == STEPS + 1:
                break
        found['repos'][repo] = {'lines': lines, 'commits': commits}
        print(repo, f'{lines:,}', commits)
    (SLICES / 'repos.json').write_text(json.dumps(found, indent=1) + '\n')


def reel(values, times, name):
    """A number that turns over at each time, resting on the last one where nothing moves."""
    last = len(values) - 1
    stops, at = ['0%{transform:translateY(0)}'], 0
    for i, t in enumerate(times):
        a, b = t / LOOP * 100, (t + 0.45) / LOOP * 100
        stops.append(f'{a:.2f}%{{transform:translateY(-{i * 1.3:.1f}em)}}{b:.2f}%{{transform:translateY(-{(i + 1) * 1.3:.1f}em)}}')
    frames = f'@keyframes {name}{{{"".join(stops)}100%{{transform:translateY(-{last * 1.3:.1f}em)}}}}'
    items = ''.join(f'<i>{v}</i>' for v in values)
    return frames, f'<span class="ui-sdk-reel"><span class="ui-sdk-loop ui-sdk-turn" style="--at:-{last * 1.3:.1f}em;animation-name:{name}">{items}</span></span>'


def squares(plus, minus):
    green = min(5 if not minus else 4, max(1, round(5 * plus / (plus + minus))))
    red = 1 if minus and green < 5 else 0
    return '<b>' + ''.join(f'<u class="{"g" if i < green else "r" if i < green + red else ""}"></u>' for i in range(5)) + '</b>'


def draw():
    data = json.loads((SLICES / 'repos.json').read_text())['repos']
    # each round takes the repositories in another order, so that the list moves in different places
    turn = [name for shift, step in ((2, 3), (5, 5), (0, 3)) for name in [list(REPOS)[(shift + step * i) % len(REPOS)] for i in range(len(REPOS))]]
    times = collections.defaultdict(list)
    for i, name in enumerate(turn):
        times[name].append(FIRST + GAP * i)
    css, rows, change = '', '', {}
    for k, (name, (language, color)) in enumerate(REPOS.items()):
        commits = data[name]['commits'][::-1]  # oldest first; the first one is what stands before the round starts
        value = data[name]['lines'] - sum(p - m for _, p, m in commits[1:])
        values = [value]
        for t, (_, p, m) in zip(times[name], commits[1:]):
            value += p - m
            values.append(value)
            change[t] = p - m
        assert value == data[name]['lines']
        a, number = reel([f'{v:,}' for v in values], times[name], f'ui-sdk-n{k}')
        b, diff = reel([f'<em>+{p:,}</em> <s>−{m:,}</s>{squares(p, m)}' for _, p, m in commits], times[name], f'ui-sdk-d{k}')
        glow = ''.join(f'{max(0, t / LOOP * 100 - 0.3):.2f}%{{opacity:0}}{(t + 0.25) / LOOP * 100:.2f}%{{opacity:1}}{(t + 1.8) / LOOP * 100:.2f}%{{opacity:0}}' for t in times[name])
        css += f'{a}\n{b}\n@keyframes ui-sdk-g{k}{{0%{{opacity:0}}{glow}100%{{opacity:0}}}}\n'
        rows += (f'<div class="ui-sdk-repo"><div class="ui-sdk-loop ui-sdk-glow" style="animation-name:ui-sdk-g{k}"></div><div><p><svg viewBox="0 0 16 16"><path d="M2 2.5A2.5 2.5 0 0 1 4.5 0h8.75a.75.75 0 0 1 .75.75v12.5a.75.75 0 0 1-.75.75h-2.5a.75.75 0 0 1 0-1.5h1.75v-2h-8a1 1 0 0 0-.714 1.7.75.75 0 1 1-1.072 1.05A2.495 2.495 0 0 1 2 11.5Zm10.5-1h-8a1 1 0 0 0-1 1v6.708A2.486 2.486 0 0 1 4.5 9h8ZM5 12.25a.25.25 0 0 1 .25-.25h3.5a.25.25 0 0 1 .25.25v3.25a.25.25 0 0 1-.4.2l-1.45-1.087a.249.249 0 0 0-.3 0L5.4 15.7a.25.25 0 0 1-.4-.2Z"/></svg><strong>{name}</strong><small>Public</small></p>'
                 f'<p class="ui-sdk-sub"><span class="ui-sdk-lang" style="background:{color}"></span>{language}</p></div>'
                 f'<div class="ui-sdk-num"><p>{number} lines</p><p class="ui-sdk-sub">{diff}</p></div></div>\n')
    total = sum(r['lines'] for r in data.values()) - sum(change.values())
    totals = [f'{total:,}']
    for t in sorted(change):
        total += change[t]
        totals.append(f'{total:,}')
    a, number = reel(totals, sorted(change), 'ui-sdk-total')
    css += a
    ring = 'CURE53 · CONNECT PROTOCOL · NOVEMBER 2026 · '
    step = 360 / len(ring)
    edge = ''.join(f'<text y="-52.5" transform="rotate({(i - len(ring) / 2 + 0.5) * step:.1f})">{c}</text>' for i, c in enumerate(ring) if c != ' ')
    teeth = ''.join(f'<path d="M0 -68V-64.5" transform="rotate({i * 6})"/>' for i in range(60))
    seal = (f'<svg class="ui-sdk-seal" viewBox="-70 -70 140 140"><g transform="rotate(-8)" fill="#87fb67"><g fill="none" stroke="#87fb67"><circle r="68" stroke-width="2"/><circle r="46.5" stroke-width="1.1"/><g stroke-width="1.2">{teeth}</g></g>'
            f'<g font-family="PP NeueBit Bold, monospace" font-size="13" text-anchor="middle">{edge}</g><text y="6" font-family="ABC Gravity Extended, sans-serif" font-weight="900" font-size="15.5" text-anchor="middle">AUDITED</text></g></svg>')
    (SLICES / 'sdk.html').write_text(f'''<style>
/* The public repositories as GitHub lists them, with the lines in each, drawn by tools/repo_lines.py from repos.json.
   Motion replays each repository's last {STEPS} real commits: a row lights, its count turns over, and the total with it.
   One round is {LOOP:.0f} s. Every number shown stood in the repository. Without motion the latest counts stand whole. */
.ui-sdk.ui {{ background: #0d1117; padding: 18px 16px 0; }}
.ui-sdk p {{ margin: 0; display: flex; align-items: center; gap: 6px; white-space: nowrap; color: inherit; font: inherit; }}
.ui-sdk .ui-sdk-org {{ font-size: 16px; font-weight: 500; padding: 0 2px 12px; justify-content: space-between; }}
.ui-sdk .ui-sdk-org svg {{ width: 20px; height: 20px; fill: #f0f6fc; }}
.ui-sdk .ui-sdk-org span {{ display: flex; align-items: center; gap: 9px; }}
.ui-sdk .ui-sdk-org em {{ font-style: normal; font-weight: 400; font-size: 12.5px; color: #9198a1; }}
.ui-sdk .ui-sdk-list {{ border: 1px solid #3d444d; border-radius: 8px; overflow: hidden; }}
.ui-sdk .ui-sdk-repo {{ position: relative; display: flex; justify-content: space-between; padding: 6px 11px; height: 45px; box-sizing: border-box; }}
.ui-sdk .ui-sdk-repo + .ui-sdk-repo {{ border-top: 1px solid #3d444d; }}
.ui-sdk .ui-sdk-repo > div {{ position: relative; }}
.ui-sdk .ui-sdk-repo > .ui-sdk-glow {{ position: absolute; inset: 0; background: linear-gradient(90deg, rgba(63, 185, 80, 0.06), rgba(63, 185, 80, 0.26)); opacity: 0; }}
.ui-sdk .ui-sdk-repo svg {{ width: 13px; height: 13px; fill: #9198a1; }}
.ui-sdk strong {{ color: #4493f8; font-weight: 500; font-size: 14.5px; }}
.ui-sdk small {{ font-size: 10px; line-height: 14px; color: #9198a1; border: 1px solid #3d444d; border-radius: 8px; padding: 0 5px; }}
.ui-sdk .ui-sdk-sub {{ font-size: 11px; color: #9198a1; margin-top: 2px; }}
.ui-sdk .ui-sdk-lang {{ width: 9px; height: 9px; border-radius: 50%; }}
.ui-sdk .ui-sdk-num p {{ justify-content: flex-end; font-variant-numeric: tabular-nums; }}
.ui-sdk .ui-sdk-num p:first-child {{ font-size: 13.5px; gap: 4px; }}
.ui-sdk .ui-sdk-reel {{ display: inline-block; height: 1.3em; line-height: 1.3em; overflow: hidden; text-align: right; font-variant-numeric: tabular-nums; }}
.ui-sdk .ui-sdk-turn {{ display: block; transform: translateY(var(--at)); }}
.ui-sdk .ui-sdk-reel i {{ display: flex; justify-content: flex-end; align-items: center; gap: 4px; height: 1.3em; font-style: normal; }}
.ui-sdk .ui-sdk-reel em {{ font-style: normal; color: #3fb950; }} .ui-sdk .ui-sdk-reel s {{ text-decoration: none; color: #f85149; }}
.ui-sdk .ui-sdk-reel b {{ display: flex; gap: 1px; margin-left: 2px; }} .ui-sdk u {{ width: 7px; height: 7px; background: #3d444d; }} .ui-sdk u.g {{ background: #3fb950; }} .ui-sdk u.r {{ background: #f85149; }}
.ui-sdk .ui-sdk-foot {{ display: flex; align-items: center; gap: 16px; padding: 12px 4px 0; }}
.ui-sdk .ui-sdk-seal {{ width: 118px; height: 118px; flex: none; }}
.ui-sdk .ui-sdk-foot p {{ font-size: 12.5px; color: #9198a1; }}
.ui-sdk .ui-sdk-foot .ui-sdk-total {{ font-family: "ABC Gravity Extended", sans-serif; font-weight: 900; font-size: 25px; color: #f0f6fc; }}
{css}
.ui-sdk .ui-sdk-loop {{ animation: {LOOP:.0f}s ease-in-out infinite backwards; animation-delay: calc((1 - var(--d, 1)) * 1000000s); }}
.ui-sdk:is(:root:has(.teardown.rm) *) * {{ animation: none !important; }}
@media (prefers-reduced-motion: reduce) {{ .ui-sdk * {{ animation: none !important; }} }}
</style>
<div class="ui ui-sdk">
  <p class="ui-sdk-org"><span><svg viewBox="0 0 16 16"><use href="#g-github"/></svg>urnetwork</span><em>Repositories</em></p>
  <div class="ui-sdk-list">
{rows}  </div>
  <div class="ui-sdk-foot">{seal}<div><p class="ui-sdk-total">{number}</p><p>lines of open source</p></div></div>
</div>
''')
    print('slices/sdk.html:', totals[0], 'to', totals[-1], 'lines')


if __name__ == '__main__':
    if '--count' in sys.argv:
        count(pathlib.Path(sys.argv[sys.argv.index('--count') + 1]))
    draw()
