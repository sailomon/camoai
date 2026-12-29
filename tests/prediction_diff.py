# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Exercise the prediction diff CLI on synthetic benchmark files."""

import hashlib
import json
from pathlib import Path
import subprocess
import sys
import tempfile
import unittest


class PredictionDiff(unittest.TestCase):
    def test_report(self):
        with tempfile.TemporaryDirectory() as tmp:
            cmd = [sys.executable, Path(__file__).resolve().parents[1] / 'scripts/prediction_diff.py']
            text = 'É x sensitive'
            digest = hashlib.sha256(text.encode()).hexdigest()
            gold = [[0, 3, 'sensitive', 'PERSON', 'direct'], [4, 13, '', 'AGE', 'quasi'],
                    [0, 1, '', 'OTHER', 'neutral']]
            for name, rows in [
                ('corpora', [dict(id=f'test-{i}', corpus='test', text=text, lang='pl', spans=gold)
                             for i in range(3)]),
                ('camo', [dict(id='test-1', sha256=digest, error='sensitive'),
                          dict(id='test-0', sha256=digest, spans=[[0, 1], [4, 6], [12, 13]])]),
                ('competitor', [dict(id='test-0', sha256=digest, spans=[[0, 1], [2, 13]]),
                                dict(id='test-1', sha256=digest, spans=[[0, 5]])])]:
                folder = Path(tmp) / name
                folder.mkdir()
                path = folder / 'test.jsonl'
                path.write_text(''.join(json.dumps(row) + '\n' for row in rows))
                cmd.extend(['--' + name, folder])
            cmd.append('test')
            output = subprocess.check_output(cmd, text=True)
            self.assertNotIn('sensitive', output)
            report = json.loads(output)
            self.assertEqual(report['counts'], dict(paired=2, missing=1, missed=1, partial=2))
            self.assertEqual([g['cause'] for g in report['groups']],
                             ['internal_gap', 'short_boundary', 'system_error'])
            self.assertEqual(report['groups'][0]['cases'][0]['start'], 4)
            path.write_text(path.read_text().replace(digest, 'sensitive'))
            bad = subprocess.run(cmd, capture_output=True, text=True)
            self.assertEqual(bad.returncode, 2)
            self.assertFalse(bad.stdout)
            self.assertNotIn('sensitive', bad.stderr)

    def _run_cli(self, corpora, camo, competitor):
        with tempfile.TemporaryDirectory() as tmp:
            for name, rows in (('corpora', corpora), ('camo', camo),
                               ('competitor', competitor)):
                folder = Path(tmp) / name
                folder.mkdir()
                content = rows if isinstance(rows, str) else ''.join(
                    json.dumps(row) + '\n' for row in rows)
                (folder / 'test.jsonl').write_text(content)
            cmd = [sys.executable,
                   Path(__file__).resolve().parents[1] / 'scripts/prediction_diff.py',
                   '--corpora', str(Path(tmp) / 'corpora'),
                   '--camo', str(Path(tmp) / 'camo'),
                   '--competitor', str(Path(tmp) / 'competitor'), 'test']
            return subprocess.run(cmd, capture_output=True, text=True)

    def test_invalid_inputs(self):
        secret = 'sensitive-doc-id'
        text = 'É x sensitive'
        digest = hashlib.sha256(text.encode()).hexdigest()
        doc = dict(id=secret, corpus='test', text=text, lang='pl',
                   spans=[[0, 3, 'sensitive', 'PERSON', 'direct']])
        prediction = dict(id=secret, sha256=digest, spans=[[0, 1]])
        def missing(row, key):
            return {k: v for k, v in row.items() if k != key}
        cases = [
            ('empty_corpora', '', [prediction], [prediction]),
            ('empty_camo', [doc], '', [prediction]),
            ('empty_competitor', [doc], [prediction], ''),
            ('malformed_corpora_json', '{"id": "' + secret, [prediction], [prediction]),
            ('malformed_prediction_json', [doc], '{"id": "' + secret, [prediction]),
            ('missing_corpus_field', [missing(doc, 'text')], [prediction], [prediction]),
            ('missing_prediction_hash', [doc], [missing(prediction, 'sha256')], [prediction]),
            ('duplicate_corpus_id', [doc, doc], [prediction], [prediction]),
            ('duplicate_prediction_id', [doc], [prediction, prediction], [prediction]),
        ]
        for name, corpora, camo, competitor in cases:
            with self.subTest(name=name):
                result = self._run_cli(corpora, camo, competitor)
                self.assertEqual(result.returncode, 2, result.stderr)
                self.assertEqual(result.stdout, '')
                self.assertTrue(result.stderr)
                self.assertNotIn(secret, result.stderr)
                self.assertNotIn('sensitive', result.stderr)


if __name__ == '__main__':
    unittest.main()
