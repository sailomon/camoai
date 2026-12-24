# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Run from the repository root with python3 tests/test_ablation.py."""
import contextlib
import io
import json
import os
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest
from unittest import mock

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import benchmark_ablation as bench
import calibrate_ner_thresholds as calibration
import measure_multilingual_ner as measure


class AblationTests(unittest.TestCase):
    def test_unicode_and_overlap(self):
        text, gold = bench.decode('ó[Σa]!')
        spans = [[0, 4, 'mask'], [2, 5, 'redact']]
        self.assertEqual(bench.score(text, gold, spans), (2, 3, 2))
        with self.assertRaises(KeyError):
            bench.score(text, gold, [[1, 4, 'mask']])

    def test_model_config(self):
        self.assertNotIn('ner', bench.config('model'))
        example = json.loads((bench.ROOT / 'examples/camoai.ner.privaite.example.json').read_text())
        expected = example['ner']['models']['privaite']
        base = bench.ROOT / 'examples'
        for variant in set(bench.VARIANTS) - {'model'}:
            spec = bench.config(variant)['ner']['models']['privaite']
            self.assertEqual(spec['recheck']['enabled'], variant != 'recheck')
            self.assertEqual(spec['backend'], 'auto')
            for field in ('model', 'fallback_model', 'config'):
                self.assertEqual(Path(spec[field]), (base / expected[field]).resolve())
                self.assertTrue(Path(spec[field]).is_absolute())
            self.assertEqual(Path(spec['tokenizer']['path']),
                             (base / expected['tokenizer']['path']).resolve())

    def test_absolutize_resolves_fallback_model_and_keeps_absolute(self):
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            absolute = str((base / 'fixed.onnx').resolve())
            config = {
                'ner': {
                    'models': {
                        'privaite': {
                            'model': 'pilot_ane_256.mlpackage',
                            'fallback_model': 'model_int8.onnx',
                            'backend': 'auto',
                            'config': 'config.json',
                            'tokenizer': {'path': 'tokenizer.json'},
                        }
                    }
                },
                'pinned': absolute,
            }
            result = calibration._absolutize(config, base)
            spec = result['ner']['models']['privaite']
            self.assertEqual(spec['model'], str((base / 'pilot_ane_256.mlpackage').resolve()))
            self.assertEqual(spec['fallback_model'], str((base / 'model_int8.onnx').resolve()))
            self.assertEqual(spec['config'], str((base / 'config.json').resolve()))
            self.assertEqual(spec['tokenizer']['path'], str((base / 'tokenizer.json').resolve()))
            self.assertEqual(spec['backend'], 'auto')
            self.assertEqual(result['pinned'], absolute)

    def test_measure_multilingual_resolves_relative_model_paths(self):
        samples = [{'text': 'Jan Kowalski', 'word': 'Kowalski', 'category': 'PER',
                    'expected': True, 'language': 'pl'}]
        with tempfile.TemporaryDirectory() as directory:
            base = Path(directory)
            config_path = base / 'config.json'
            config_path.write_text(json.dumps({
                'ner': {
                    'models': {
                        'privaite': {
                            'model': 'models/pilot_ane_256.mlpackage',
                            'fallback_model': 'models/model_int8.onnx',
                            'backend': 'auto',
                            'config': 'models/config.json',
                            'tokenizer': {'path': 'models/tokenizer.json'},
                        }
                    }
                }
            }))
            samples_path = base / 'samples.json'
            samples_path.write_text(json.dumps(samples))
            captured = {}

            class FakeSystem:
                def __init__(self, *, binary, config):
                    captured['config'] = config

                def setup(self):
                    pass

                def teardown(self):
                    pass

                def _request(self, method, path):
                    if (method, path) != ('GET', '/metrics'):
                        raise AssertionError(f'Unexpected metrics request: {method} {path}')
                    return 200, {}, b'camoai_ner_verified_samples 1\n'

            argv = ['measure_multilingual_ner.py', '--binary', str(base / 'camoai'),
                    '--config', str(config_path), '--samples', str(samples_path)]
            with mock.patch.object(measure, 'System', FakeSystem), \
                    mock.patch.object(sys, 'argv', argv), \
                    contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(measure.main(), 0)
            spec = captured['config']['ner']['models']['privaite']
            self.assertEqual(Path(spec['model']), (base / 'models/pilot_ane_256.mlpackage').resolve())
            self.assertEqual(Path(spec['fallback_model']), (base / 'models/model_int8.onnx').resolve())
            self.assertEqual(Path(spec['config']), (base / 'models/config.json').resolve())
            self.assertEqual(Path(spec['tokenizer']['path']), (base / 'models/tokenizer.json').resolve())
            self.assertEqual(spec['verified_samples'], samples)

    def test_pattern_partition_without_model(self):
        binary = Path(os.environ.get('CAMOAI_EXACT_SPANS',
                                     bench.ROOT / 'build/camo_exact_spans'))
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
