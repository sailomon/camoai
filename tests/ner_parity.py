# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Exercise the parity report without requiring model assets or Python ML packages."""
import sys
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


if __name__ == '__main__':
    unittest.main()
