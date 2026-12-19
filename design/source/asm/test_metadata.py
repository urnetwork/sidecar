"""Exercise the §2.8 ranges with the exact decision and list used by this checkout."""
from pathlib import Path
import runpy
import unittest


source = Path(__file__).resolve().parents[1]
span = runpy.run_path(str(source / 'asm' / 'common.py'))['metadata_span']
history = (source / 'sections' / '02-TRUST.md').read_text()
api = list(range(1, 16))


class TestMetadataRanges(unittest.TestCase):
    def test_resume(self):
        self.assertEqual(span('api', api, history, source), 'api-1 to api-15')
        self.assertEqual(span('api', api + [17], history, source), 'api-1 to api-15 and api-17')
        self.assertEqual(span('api', api + [17, 18, 19], history, source), 'api-1 to api-15 and api-17 to api-19')
        self.assertEqual(span('evs', list(range(1, 18)), history, source), 'evs-1 to evs-17')

    def test_numbering(self):
        for numbers in (api[:-1], api[1:], api + [16], api + [16, 17], api + [18], api + [17, 19],
                        api + [17, 17], api[:-1] + [14, 17]):
            with self.subTest(numbers=numbers), self.assertRaises(AssertionError):
                span('api', numbers, history, source)
        for numbers in ([1, 3], [1, 2, 2], api + [17]):
            with self.subTest(numbers=numbers), self.assertRaises(AssertionError):
                span('evs', numbers, history, source)

    def test_retirement_history(self):
        for marker in ('QD-1029', 'owner decision 588', 'adds no row'):
            with self.subTest(marker=marker), self.assertRaises(AssertionError):
                span('api', api + [17], history.replace(marker, '?'), source)


if __name__ == '__main__':
    unittest.main()
