"""Exercise the design assembler's citation inventory, including its named sources."""
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


source = Path(__file__).resolve().parents[1]


class TestDecisionCitations(unittest.TestCase):
    def citations(self, directory):
        result = self.work / 'cites.json'
        subprocess.run([sys.executable, '-I', source / 'asm' / 'cites10.py', directory, result],
                       check=True, stdout=subprocess.PIPE)
        return json.loads(result.read_text())

    def setUp(self):
        work = tempfile.TemporaryDirectory()
        self.addCleanup(work.cleanup)
        self.work = Path(work.name)

    def test_owner_registers(self):
        result = self.citations(source)
        self.assertEqual(result['uncited'], [])
        self.assertEqual(result['bad'], [])
        self.assertEqual(set(map(int, result['cited'])), set(range(1, 823)) | set(range(901, 1103)) | set(range(1120, 1129)) | {1131, 1136, 1137, 1138, 1139, 1140, 1141, 1142, 1143, 1144, 1145, 1146, 1147, 1148, 1149, 1150, 1151, 1152, 1153, 1154, 1155, 1156, 1157, 1158} | set(range(1159, 1202)))
        self.assertEqual(result['sources']['935'], 'DESIGN-COMPUTE.md')
        self.assertEqual(result['sources']['1024'], 'DESIGN-UI.md')
        self.assertEqual(result['sources']['1093'], 'DESIGN §§11.12, 16.8, 20.4')

    def test_named_sources(self):
        base = self.work / 'design' / 'source'
        (base / 'sections').mkdir(parents=True)
        (base / 'owner').mkdir()
        ledger = (source / 'owner' / 'DECISIONS.md').read_text()
        (base / 'owner' / 'DECISIONS.md').write_text(ledger)
        compute = '| CO-52 | Attached model | §1 |\n'
        ui = '> UI-23 (2026-11-30): Sharing\n'
        main = '**D-QUOTA-18 (adopted by the owner 2026-12-02, QD-1680).** Chosen downgrade.\n'
        for label, co, statement, quota, omitted in [
            ('matching sources', compute, ui, main, set()),
            ('missing target', '', ui, main, {935}),
            ('wrong key', compute.replace('52', '520'), ui.replace('23', '230'), main.replace('1680', '16801'),
             {935, 1024, 1087}),
            ('wrong document', ui, compute, '', {935, 1024, 1087}),
            ('mention', 'See CO-52.\n', '> See UI-23.\n', 'See QD-1680.\n', {935, 1024, 1087}),
            ('fenced example', '```\n' + compute + '```\n', ui, main, {935}),
            ('comment', '<!--\n' + compute + '-->\n', ui, main, {935}),
            ('duplicate', compute + compute, ui + ui, main, {935, 1024}),
        ]:
            for name, text in [('DESIGN-COMPUTE.md', co), ('DESIGN-UI.md', statement)]:
                (self.work / name).write_text('## Owner statements\n' + text + '\n## Appendix\n' + compute + ui)
            (base / 'sections' / '20-QUOTA.md').write_text(quota)
            (base / 'sections' / '01-CTX.md').write_text(main + 'Owner decisions 1-3 and 935-1095. Owner decision 935.\n')
            result = self.citations(base)
            self.assertEqual({935, 1024, 1087}.intersection(result['uncited']), omitted, label)
            self.assertEqual(result['cited']['3'], [1], label)
            self.assertEqual(result['summary_ranges'], [[1, 935, 1095]], label)
        (self.work / 'DESIGN-COMPUTE.md').write_text('## Owner statements\n' + compute)
        (base / 'owner' / 'DECISIONS.md').write_text(ledger.replace('DESIGN-COMPUTE.md, CO-52,', 'DESIGN-UI.md, CO-52,'))
        self.assertIn(935, self.citations(base)['uncited'])
        start = ledger.index('\n935. **')
        duplicate = ledger[start:ledger.index('\n936. **', start)]
        (base / 'owner' / 'DECISIONS.md').write_text(ledger + duplicate)
        self.assertIn(935, self.citations(base)['uncited'])

    def test_each_named_section_is_required(self):
        base = self.work / 'design' / 'source'
        (base / 'sections').mkdir(parents=True)
        (base / 'owner').mkdir()
        (base / 'owner' / 'DECISIONS.md').write_bytes((source / 'owner' / 'DECISIONS.md').read_bytes())
        for name in ('DESIGN-COMPUTE.md', 'DESIGN-UI.md'):
            (self.work / name).write_text('')
        for name in ('11-EVS.md', '16-MCP.md', '20-QUOTA.md'):
            (base / 'sections' / name).write_bytes((source / 'sections' / name).read_bytes())
        self.assertNotIn(1093, self.citations(base)['uncited'])
        quota = base / 'sections' / '20-QUOTA.md'
        original = quota.read_text()
        for old, new in [('evs_read_receipt_bytes: 8kib', 'evs_read_receipt_bytes: 4kib'),
                         ('evs_read_receipts_per_repo_day: 256', 'evs_read_receipts_per_repo_day: 2560')]:
            for stale in ['', f'\n<!--\n  {old}\n-->', f'\n  # {old}']:
                quota.write_text(original.replace(old, new + stale))
                self.assertIn(1093, self.citations(base)['uncited'], old + stale)


if __name__ == '__main__':
    unittest.main()
