#!/usr/bin/env python3
"""Prints what the board and the records hold about one track, for a FINAL-MERGE1 lane agent.

usage: python3 -I item.py <track> [--full]

Sections: the board queue entry or SPLIT1 assignment (queue.json), the first-path inventory row
(codex-first-path-tracks.json), the landing dispatch entry, the published split ledger (deps, held,
landed commits), lines naming the track in FINAL-MERGE1.md and the dispatch log, its branches and
worktrees in every ROOT repo, any sc/split1-* branch whose name shares a word with it, and this run's
status file. Long values are cut unless --full is given.
"""
import json
import os
import re
import subprocess
import sys

ROOT = '/Users/builder/urnetwork-sidecar'
LANES = ROOT + '/.stack/scratch/lanes'
BOARD = LANES + '/split1-rebalanced-12'
SPLIT = '/Volumes/Extend/urnetwork-sidecar/split1-handoff-6c89528b/handoff/split1-companions'
FULL = '--full' in sys.argv
CUT = 100000 if FULL else 6000


def show(title, value):
    text = value if isinstance(value, str) else json.dumps(value, indent=1, ensure_ascii=False)
    if len(text) > CUT:
        text = text[:CUT] + f'\n... ({len(text) - CUT} more characters; rerun with --full)'
    print(f'## {title}\n{text}\n')


def load(path):
    try:
        with open(path) as f:
            return json.load(f)
    except Exception as e:
        return {'_error': str(e)}


def grep(path, needle, limit=25, width=700):
    out = []
    try:
        with open(path, errors='replace') as f:
            for n, line in enumerate(f, 1):
                if needle in line:
                    line = line.rstrip('\n')
                    if len(line) > width and not FULL:
                        i = line.find(needle)
                        lo = max(0, i - width // 2)
                        line = ('...' if lo else '') + line[lo:lo + width] + '...'
                    out.append(f'{n}: {line}')
                    if len(out) >= limit:
                        out.append('(more lines cut)')
                        break
    except Exception as e:
        out.append(f'({e})')
    return '\n'.join(out) or '(none)'


def git(repo, *argv):
    try:
        return subprocess.run(['git', '-C', repo, *argv], capture_output=True, text=True, timeout=60).stdout.strip()
    except Exception as e:
        return f'({e})'


FM1 = LANES + '/fm1'


def repositories():
    """Consider only ordinary repository directories, excluding private paths before inspection."""
    for name in sorted(os.listdir(ROOT)):
        if name == "vault" or name.startswith("."):
            continue
        path = os.path.join(ROOT, name)
        if not os.path.islink(path) and os.path.isdir(os.path.join(path, ".git")):
            yield name


def locate(rev):
    """Where a commit or tree id can be found now: a ROOT repo, else an Extend clone, else an Extend bundle head."""
    hits = []
    for repo in repositories():
        path = os.path.join(ROOT, repo)
        if os.path.exists(os.path.join(path, '.git')):
            for kind in ('commit', 'tree'):
                if subprocess.run(['git', '-C', path, 'cat-file', '-e', f'{rev}^{{{kind}}}'], capture_output=True).returncode == 0:
                    hits.append(f'ROOT/{repo} ({kind})')
                    break
    if hits:
        return hits
    try:
        with open(FM1 + '/extend-bundle-heads.txt') as f:
            for line in f:
                if line.startswith(rev[:12]) or line.startswith(rev[:len(rev)]):
                    hits.append('bundle ' + line.strip())
    except Exception:
        pass
    try:
        with open(FM1 + '/extend-clones.txt') as f:
            clones = [c.strip() for c in f if c.strip()]
    except Exception:
        clones = []
    for clone in clones:
        if {"vault", ".tests.yml"}.intersection(os.path.normpath(clone).split(os.sep)):
            continue
        for kind in ('commit', 'tree'):
            if subprocess.run(['git', '-C', clone, 'cat-file', '-e', f'{rev}^{{{kind}}}'], capture_output=True).returncode == 0:
                hits.append(f'clone {clone} ({kind})')
                break
        if len(hits) >= 3:
            break
    return hits or ['NOT FOUND (it may have been on /Volumes/SidecarFast/tmp, deleted 2026-12-14; see LOSS-2026-12-14.md)']


def main():
    args = [a for a in sys.argv[1:] if not a.startswith('--')]
    if len(args) != 1:
        sys.exit(__doc__)
    track = args[0]
    if not re.fullmatch(r'[a-zA-Z0-9][\w.-]*', track) or track == 'vault':
        sys.exit('invalid track name')

    for path in sorted(os.listdir(FM1 + '/lanes')) if os.path.isdir(FM1 + '/lanes') else []:
        if not path.endswith('.json'):
            continue
        lane = load(FM1 + '/lanes/' + path)
        for it in lane.get('items', []):
            if it.get('note', '').lstrip().startswith('Moved to lane'):
                continue
            if it.get('track') == track or track in it.get('tracks', []):
                text = f"lane {lane.get('id')}, item {it.get('track')}, kind {it.get('kind')}"
                if it.get('tracks'):
                    text += f"\ncovers: {', '.join(it['tracks'])}"
                if it.get('waitFor'):
                    text += f"\nwaits for: {', '.join(it['waitFor'])}"
                if it.get('repos'):
                    text += f"\nrepos: {it['repos']}"
                if it.get('brief'):
                    text += f"\nbrief: {it['brief']}"
                text += '\n\n' + (it.get('note') or '(no orchestrator note)')
                print(f'## the orchestrator\'s lane entry and note for this item\n{text}\n')

    queue = load(BOARD + '/queue.json')
    found = False
    for lane in queue.get('lanes', []):
        for entry in lane.get('queue', []):
            if entry.get('track') == track:
                show(f'board queue entry (lane {lane["id"]}: {lane["name"]})', entry)
                found = True
        if track in lane.get('split_reconciliation', []):
            print(f'## SPLIT1 reconciliation lane: {lane["id"]}\n')
    for s in queue.get('split_assignments', []):
        if s.get('track') == track:
            show('SPLIT1 assignment (queue.json split_assignments)', s)
            found = True
    if track in queue.get('excluded_queued', {}):
        show('excluded from the queue', queue['excluded_queued'][track])
    if not found:
        print('## not on the board queue (an extra item, or a name the orchestrator gave)\n')

    inv = load(LANES + '/codex-first-path-tracks.json')
    rows = [r for r in inv.get('tracks', []) if r.get('track') == track]
    show('first-path inventory row (codex-first-path-tracks.json)', rows or '(none)')
    revs = []
    for r in rows:
        for m in re.finditer(r'"(?:revision|tree|tested_tree)": "([0-9a-f]{7,40})"', json.dumps(r)):
            if m.group(1) not in revs:
                revs.append(m.group(1))
    if revs:
        show('where the inventory row\'s revisions are now', '\n'.join(f'{v}: ' + '; '.join(locate(v)) for v in revs[:8]))

    disp = load(BOARD + '/direct-path-landing-dispatch.json')
    for stream in (disp.get('streams') or []):
        entries = stream if isinstance(stream, list) else [stream]
        for e in entries:
            if isinstance(e, dict) and e.get('track') == track:
                show('direct-path landing dispatch entry', e)

    if not os.path.exists(SPLIT):
        print('## the split handoff copy is missing; check the local evidence (see fm1/LOSS-2026-12-14.md)\n')
    deps = load(SPLIT + '/land/deps.json')
    if isinstance(deps, dict) and track in deps:
        show('published split deps.json entry', deps[track])
    held = SPLIT + '/land/held/' + track
    if os.path.exists(held):
        show('published split held decision files', subprocess.run(['ls', '-la', held], capture_output=True, text=True).stdout)
    show('published split landed-full-commits.tsv rows', grep(SPLIT + '/landed-full-commits.tsv', track, limit=40, width=400))
    for name in ('pending-tracks.txt', 'landed-tracks.txt'):
        path = SPLIT + '/land/' + name
        try:
            with open(path) as f:
                if track in {line.strip() for line in f}:
                    print(f'## listed in published split land/{name}\n')
        except Exception:
            pass

    show('FINAL-MERGE1.md lines naming it', grep(ROOT + '/sidecar/FINAL-MERGE1.md', track))
    show('dispatch log lines naming it (ACTIVE-DISPATCH.md)', grep(BOARD + '/ACTIVE-DISPATCH.md', track, limit=15))
    for name in ('integration.json', 'draft-overlap.json', 'architecture-followups.json', 'SPLIT1-HANDOFF.md'):
        hits = grep(BOARD + '/' + name, track, limit=8, width=500)
        if hits != '(none)':
            show(f'{name} lines naming it', hits)

    words = [w for w in re.split(r'[-_]', track) if len(w) > 3 and w not in ('harness', 'storage', 'android', 'sidecar')]
    lines = []
    for repo in repositories():
        path = os.path.join(ROOT, repo)
        if not os.path.exists(os.path.join(path, '.git')):
            continue
        refs = git(path, 'for-each-ref', '--format=%(refname:short) %(objectname:short) %(committerdate:short) %(subject)',
                   f'refs/heads/sc/{track}', f'refs/heads/sc/{track}-*', 'refs/heads/sc/split1-*', f'refs/sidecar-candidates/{track}/')
        for line in refs.splitlines():
            name = line.split(' ', 1)[0]
            if name in (f'sc/{track}',) or name.startswith(f'sc/{track}-') or 'sidecar-candidates' in name \
                    or (name.startswith('sc/split1-') and any(w in name for w in words)):
                ahead = git(path, 'rev-list', '--count', f'sidecar..{name}')
                behind = git(path, 'rev-list', '--count', f'{name}..sidecar')
                lines.append(f'{repo}: {line}  (ahead {ahead}, behind {behind})')
    show('branches (sc/<track>*, matching sc/split1-*, pinned candidates)', '\n'.join(lines) or '(none)')
    link = ROOT + '/.tracks/' + track
    if os.path.islink(link):
        print(f'## .tracks/{track} -> {os.readlink(link)}\n')
    elif os.path.isdir(link):
        print(f'## .tracks/{track} is a directory: {sorted(os.listdir(link))[:12]}\n')
    else:
        print(f'## no .tracks/{track} yet\n')

    for brief_dir in ('f60', 'f61', 'f62'):
        path = f'{ROOT}/.stack/briefs/{brief_dir}/{track}.md'
        if os.path.exists(path):
            print(f'## brief: {path}\n')
    status = ROOT + '/.stack/state/fm1/status/' + track + '.json'
    if os.path.exists(status):
        show('this run\'s status file', load(status))


if __name__ == "__main__":
    main()
