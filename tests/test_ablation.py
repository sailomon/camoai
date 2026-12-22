# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Run from the repository root with python3 tests/test_ablation.py."""
import json
from pathlib import Path
import subprocess
import sys
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import benchmark_ablation as bench


class AblationTests(unittest.TestCase):
    def test_unicode_and_overlap(self):
        text, gold = bench.decode('ó[Σa]!')
        spans = [[0, 4, 'mask'], [2, 5, 'redact']]
        self.assertEqual(bench.score(text, gold, spans), (2, 3, 2))
        with self.assertRaises(KeyError):
            bench.score(text, gold, [[1, 4, 'mask']])

    def test_model_config(self):
        self.assertNotIn('ner', bench.config('model'))
        for variant in set(bench.VARIANTS) - {'model'}:
            spec = bench.config(variant)['ner']['models']['privaite']
            self.assertEqual(spec['recheck']['enabled'], variant != 'recheck')

    def test_pattern_partition_without_model(self):
        binary = bench.ROOT / 'build/camo_exact_spans'
        if not binary.exists():
            self.skipTest('build camo_exact_spans for this check')
        for variant, expected in [('all', [True, True]), ('context', [True, False]),
                                  ('regex', [False, True])]:
            result = subprocess.run([binary, '--ablate', variant], env={}, check=True,
                                    input='["dev@example.org", "smtp_secret=orange"]\n',
                                    text=True, capture_output=True)
            self.assertEqual([bool(json.loads(line)) for line in result.stdout.splitlines()], expected)


if __name__ == '__main__':
    unittest.main()
