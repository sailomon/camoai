# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Exercise the parity report without requiring model assets or Python ML packages."""
import json
import subprocess
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
from verify_ner_parity import _difference, _ranges


class ParityTest(unittest.TestCase):
    def test_tokens(self):
        expected = [(32, 0, 3), (42, 3, 5)]
        for actual, stage in [(expected[:1], 'token_ids'), ([(32, 0, 3), (43, 3, 5)], 'token_ids'),
                              ([(32, 0, 3), (42, 3, 4)], 'offsets')]:
            self.assertEqual(_difference(expected, actual, 'tokens'), dict(stage=stage, token_index=1))

    def test_overlap(self):
        self.assertEqual(_ranges(255), [(0, 254), (190, 255)])
        first = (0, 190, 2, .8)
        expected = [first, (190, 190, 4, .9)]
        self.assertIsNone(_difference(expected, [first, (190, 190, 4, .9000001)], 'windows'))
        for tail, stage in [([], 'windows'), ([(191, 190, 4, .9)], 'windows'),
                            ([(190, 190, 4, .91)], 'scores'), ([(190, 190, 5, .9)], 'labels')]:
            self.assertEqual(_difference(expected, [first] + tail, 'windows'),
                             dict(stage=stage, token_index=190, window_start=190))

    def test_span_coordinates_stay_private(self):
        self.assertEqual(_difference([(10, 55)], [(10, 56)], 'merged_spans'),
                         dict(stage='merged_spans', span_index=0))

    def test_invalid_fixture_cli(self):
        secret = 'parity-secret-fixture'
        script = Path(__file__).resolve().parents[1] / 'scripts/verify_ner_parity.py'
        cases = [
            ('empty_file', ''),
            ('empty_list', '[]'),
            ('malformed_json', '{"' + secret + '":'),
            ('missing_text_field', json.dumps([{'text': secret}])),
            ('empty_text', json.dumps([''])),
            ('wrong_root_type', json.dumps({'text': secret})),
        ]
        with tempfile.TemporaryDirectory() as tmp:
            for name, content in cases:
                with self.subTest(name=name):
                    fixture = Path(tmp) / f'{name}.json'
                    fixture.write_text(content)
                    result = subprocess.run(
                        [sys.executable, str(script), '--fixture', str(fixture)],
                        capture_output=True, text=True)
                    self.assertEqual(result.returncode, 2, result.stderr)
                    self.assertEqual(result.stdout, '')
                    self.assertTrue(result.stderr)
                    self.assertNotIn(secret, result.stderr)


if __name__ == '__main__':
    unittest.main()
