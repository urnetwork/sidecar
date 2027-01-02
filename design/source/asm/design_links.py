"""Check the paths and fragments used by the design set against this build."""

from functools import cache
from html import unescape
import os
from pathlib import Path
import re
import runpy
import sys
from urllib.parse import unquote, urlsplit


common = runpy.run_path(str(Path(__file__).with_name('common.py')))
# Designs use inline Markdown links, images, explicit HTML anchors and
# GitHub line references. Ignore examples inside code spans and fences.
CODE = re.compile(r'(`+)[^`]*?\1')
LINK = re.compile(r'\]\((?:<([^>]+)>|([^\s()]+))(?:\s+"[^"]*")?\)')
ANCHOR = re.compile(r'''<[^>]+\s(?:id|name)=["']([^"']+)["']''')
LINE = re.compile(r'L([1-9]\d*)(?:-L([1-9]\d*))?')


def links(text):
    """Yield the source line and target of each relative reference."""
    lines = text.splitlines()
    for number, (line, code) in enumerate(zip(lines, common['code_mask'](lines)), 1):
        if code or '](' not in line:
            continue
        for match in LINK.finditer(CODE.sub('', line)):
            target = urlsplit(unescape(match[1] or match[2]))
            if not target.scheme and not target.netloc and not target.path.startswith('/'):
                yield number, unquote(target.path), unquote(target.fragment)


@cache
def fragments(path):
    """The explicit anchors, heading slugs and number of lines in a target."""
    text = path.read_text(encoding='utf-8')
    anchors = set(ANCHOR.findall(text))
    if path.suffix == '.md':
        slugger = common['Slugger']()
        anchors.update(slugger.slug(title) for _, _, title in common['headings'](text))
    return anchors, len(text.splitlines())


def contains(path, fragment):
    """Whether a target exists, including the requested section or line range."""
    if not fragment or not path.is_file():
        return not fragment and path.exists()
    anchors, count = fragments(path)
    if lines := LINE.fullmatch(fragment):
        return int(lines[1]) <= int(lines[2] or lines[1]) <= count
    return fragment in anchors


def check(root, generated):
    """Use the generated documents even when the output directory is temporary."""
    documents = {path.name: path for path in root.glob('DESIGN*.md')}
    documents.update(generated)
    missing = []
    siblings = set()
    checked = 0
    for name, path in sorted(documents.items()):
        for number, link, fragment in links(path.read_text(encoding='utf-8')):
            # As written: a tree may be laid out as links to another.
            destination = Path(os.path.normpath(root / (link or name)))
            # A standalone checkout need not have the other repositories.
            if not destination.is_relative_to(root):
                relative = destination.relative_to(root.parent)
                if not (root.parent / relative.parts[0]).is_dir():
                    siblings.add(relative.parts[0])
                    continue
            if destination.parent == root:
                destination = documents.get(destination.name, destination)
            if not contains(destination, fragment):
                target = f'{link}#{fragment}' if fragment else link
                missing.append(f'{name}:{number}: missing {target}')
            checked += 1
    if siblings:
        print('Siblings unavailable for link checks:', ', '.join(sorted(siblings)))
    if missing:
        raise SystemExit('\n'.join(missing))
    print(f'Checked {checked} local references in {len(documents)} designs')


if __name__ == '__main__':
    main = Path(sys.argv[2])
    check(Path(sys.argv[1]).resolve(), {
        'DESIGN.md': main,
        'DESIGN-DEFER.md': main.with_name('DESIGN-DEFER.md'),
        'DESIGN-COMPUTE.md': main.with_name('DESIGN-COMPUTE.md'),
    })
