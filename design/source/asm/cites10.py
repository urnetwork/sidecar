"""Owner-decision citations per section: 'owner decision N' and 'owner decisions N, M-K and L', code blocks included.
A range spanning more than MAXSPAN decisions (such as "owner decisions 1-145") is a summary, not a citation of each
decision: it is recorded under summary_ranges and counts toward neither "implemented in" nor the uncited check.
For named sources, 'cited' keeps the numeric section list (possibly empty) and 'sources' records the target.
Usage: python3 -I cites10.py <design_dir> <out_json>
"""
import re, sys, json, pathlib, collections, runpy

asm = pathlib.Path(__file__).parent
common = runpy.run_path(str(asm / 'common.py'))
front = runpy.run_path(str(asm / 'data_front10.py'))
base = pathlib.Path(sys.argv[1])
MAXD = 1562
# The build's folds start at 901. The owner's release-key amendment occupies 822.
# 1407 to 1410 and 1412 to 1419 have no row yet
RESERVED = set(range(823, 901)) | set(range(1103, 1120)) | {1457} | set(range(1459, 1461)) | set(range(1462, 1464)) | {1465} | set(range(1467, 1469)) | {1471} | {1474} | set(range(1476, 1480)) | set(range(1481, 1487)) | {1488} | set(range(1490, 1492)) | set(range(1494, 1496)) | set(range(1497, 1504)) | set(range(1505, 1509)) | set(range(1510, 1515)) | set(range(1516, 1530)) | set(range(1531, 1539)) | set(range(1540, 1543)) | {1544} | set(range(1546, 1562))
MAXSPAN = 10
summary = []
NUM = r'\d{1,4}(?!\d)(?:\s*[-–]\s*\d{1,4}(?!\d))?(?![.]\d)(?!:\d)(?!-\d)'
CITE = re.compile(r'([Oo]wner)\s+(?:#\s*)?(decisions?)\s+(' + NUM + r'(?:(?:\s*,\s*(?:and\s+)?|\s+and\s+)' + NUM + r')*)')
def expand(s):
    out = []
    for part in re.split(r'\s*,\s*(?:and\s+)?|\s+and\s+', s.strip()):
        m = re.match(r'(\d+)\s*[-–]\s*(\d+)$', part.strip())
        if m:
            a, b = int(m.group(1)), int(m.group(2))
            if b - a + 1 > MAXSPAN:
                summary.append((CUR[0], a, b))
                continue
            out.extend(range(a, b + 1))
        elif part.strip().isdigit():
            out.append(int(part.strip()))
    return out


COMMENT = re.compile(r'<!--.*?(?:-->|\Z)', re.S)


def visible_prose(text):
    lines = text.splitlines()
    masked = common['code_mask'](lines)
    visible = '\n'.join('' if hidden else line for line, hidden in zip(lines, masked))
    return COMMENT.sub(' ', visible)


def statement_counts(document, pattern):
    """Only definitions under Owner statements count. Appendix F repeats the CO keys."""
    visible = visible_prose(document.read_text())
    parts = re.split(r'^## Owner statements$', visible, flags=re.M)
    if len(parts) != 2:
        return {}
    statements = re.split(r'^#{1,2} ', parts[1], maxsplit=1, flags=re.M)[0]
    return collections.Counter(re.findall(pattern, statements, re.M))


def design_target(key, target, sections):
    """QD entries refer to a decision in a section or to specific rules across sections."""
    if re.fullmatch(r'DESIGN §\d+', target):
        text = sections.get(target.removeprefix('DESIGN §'), '')
        decision = r'^\*\*[^*\n]*\bowner\b[^*\n]*, ' + re.escape(key) + r'\)\.\*\* \S'
        return len(re.findall(decision, visible_prose(text), re.M)) == 1

    # Only the primary section names the QD. Check the dependent rules in their own subsections too.
    rules = {
        'QD-1731': {'2.7': ('safety numbers', 'one pairing number made from both identity keys'),
                    '5.6': ('key hash of the verified identity key (QD-1731)', 'two distinct 32-byte identity key hashes')},
        'QD-1809': {'11.12': ('8 KiB, QD-1809', 'evs_read_receipts_per_repo_day` (256)'),
                    '16.8': ('8 KiB a deposit and 256 a day per repo',),
                    '20.4': ('evs_read_receipts_per_repo_day: 256', 'evs_read_receipt_bytes: 8kib')},
    }
    if key not in rules or target != 'DESIGN §§' + ', '.join(rules[key]):
        return False
    for number, claims in rules[key].items():
        # The safety formulas, budget and quota rows are normative fenced text.
        text = COMMENT.sub(' ', sections.get(number.split('.')[0], ''))
        lines = text.split('\n')
        headings = [(i, title.split()[0]) for i, level, title in common['headings'](text) if level <= 3]
        headings.append((len(lines), None))
        bodies = ['\n'.join(lines[i + 1:j]) for (i, label), (j, _) in zip(headings, headings[1:]) if label == number]
        if len(bodies) != 1:
            return False
        for claim in claims:
            start = r'^[ \t]*' if number == '20.4' else r'(?<![\w-])'
            if not re.search(start + re.escape(claim) + r'(?![\w-])', bodies[0], re.M):
                return False
    return True


def named_sources(sections):
    """Join each index key to its own ledger entry and then to the designated source."""
    root = base.parent.parent
    counts = {
        'DESIGN-COMPUTE.md': statement_counts(root / 'DESIGN-COMPUTE.md',
                                              r'^\| (CO-\d+) \| \S[^|\n]* \| \S[^|\n]* \|$'),
        'DESIGN-UI.md': statement_counts(root / 'DESIGN-UI.md',
                                         r'^> (UI-\d+) \(\d{4}-\d\d-\d\d.*\):(?: \S.*|\n> - Q-UI-\d+: \S.*)$'),
    }
    ledger = visible_prose((base / 'owner' / 'DECISIONS.md').read_text())
    entries = {}
    for entry in re.split(r'(?=^\d+\. \*\*)', ledger, flags=re.M):
        heading, _, body = entry.partition('\n')
        if heading in entries:
            entries[heading] = None
        else:
            entries[heading] = re.findall(r'^    - Source: (.*)$', body.partition('\n## ')[0], re.M)

    found = {}
    for number, title, _ in front['INDEX']:
        target = front['DECISION_SOURCES'].get(number)
        if not target:
            continue
        key = title.partition(' · ')[0]
        source_line = f"{target}, {key}, {front['DATES'][number]}."
        if entries.get(f'{number}. **{title}**') != [source_line]:
            continue
        if target in counts:
            if counts[target].get(key) != 1:
                continue
        elif not design_target(key, target, sections):
            continue
        found[number] = target
    return found


sections = {}
cited = collections.defaultdict(set)
bad = []
count = collections.Counter()
CUR = [None]
for f in sorted((base / 'sections').glob('*.md')):
    num = int(f.name[:2])
    CUR[0] = num
    t = f.read_text()
    sections[str(num)] = t
    for m in CITE.finditer(t):
        for n in expand(m.group(3)):
            if 1 <= n <= MAXD and n not in RESERVED:
                cited[n].add(num); count[n] += 1
            else:
                bad.append({'file': f.name, 'match': m.group(0)})
sources = named_sources(sections)
for n in front['DECISION_SOURCES']:
    if n in sources:
        cited.setdefault(n, set())
        count[n] += 1
    else:
        # A numeric mention elsewhere cannot stand in for a missing source.
        cited.pop(n, None)
        count.pop(n, None)
res = {'sources': sources, 'cited': {n: sorted(cited[n]) for n in sorted(cited)},
       'uncited': [n for n in range(1, MAXD + 1) if n not in cited and n not in RESERVED],
       'bad': bad, 'counts': dict(count), 'summary_ranges': summary}
pathlib.Path(sys.argv[2]).write_text(json.dumps(res, indent=1))
print('distinct cited', len(cited), 'uncited', res['uncited'], 'bad', bad[:10])
