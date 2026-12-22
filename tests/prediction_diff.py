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


if __name__ == '__main__':
    unittest.main()
