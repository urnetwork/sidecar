"""Derive the compute register totals after matching their IDs to the design."""

from collections import Counter
from pathlib import Path
import re
import sys


# Section 61 describes these eight decisions in prose. Only Appendix A
# labels them individually. Appendix B retains the retired question in §46.
REGISTER_ONLY = {f'D-SHL-{number}' for number in range(1, 9)} | {'Q-GPLAN-1'}
DECLARATION = re.compile(r'^(?:- )?(?:\*\*|\| )([DQ]-[A-Z0-9-]+-\d+)\b', re.M)
ROW = re.compile(r'^\| ([DQ]-[A-Z0-9-]+-\d+) \|', re.M)


def generate(text):
    """Reject a missing, duplicate or unexpected row even if the totals agree."""
    body, appendix = text.split('## Appendix A. Decision register')
    decisions, appendix = appendix.split('## Appendix B. Question register')
    questions, _ = appendix.split('## Appendix C.')
    declared = Counter(DECLARATION.findall(body))
    declared.update(REGISTER_ONLY)
    for kind, register in [('D', decisions), ('Q', questions)]:
        expected = Counter({name: count for name, count in declared.items() if name.startswith(kind + '-')})
        rows = Counter(ROW.findall(register))
        duplicates = sorted(name for name in expected.keys() | rows.keys() if expected[name] > 1 or rows[name] > 1)
        if duplicates or expected != rows:
            raise ValueError(f'{kind} register duplicates {duplicates}, missing {sorted(expected - rows)}, '
                             f'unexpected {sorted(rows - expected)}')
        text, changed = re.subn(rf'^Every {kind}- item, [0-9,]+ in all,', f'Every {kind}- item, {len(rows):,} in all,',
                                text, flags=re.M)
        if changed != 1:
            raise ValueError(f'expected one total for the {kind} register, found {changed}')
    return text


if __name__ == '__main__':
    source, target = map(Path, sys.argv[1:])
    original = source.read_text(encoding='utf-8')
    result = generate(original)
    if target != source or result != original:
        target.write_text(result, encoding='utf-8')
