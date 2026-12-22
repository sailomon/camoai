# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

import hashlib
import json
from pathlib import Path
import sys
import tempfile
from types import SimpleNamespace
import unittest

sys.path.insert(0, str(Path(__file__).resolve().parents[1] / 'scripts'))
import prediction_diff as diff


class PersonDiff(unittest.TestCase):
    def test_transitions(self):
        with tempfile.TemporaryDirectory() as tmp:
            folders = {key: Path(tmp, key) for key in ('corpora', 'previous', 'camo', 'competitor')}
            for path in folders.values():
                path.mkdir()
            for lang, name, spans in [('fi', 'Ää Öö', [[3, 5]]), ('el', 'Ωω Αα', [[0, 2]]),
                                      ('pl', 'Łł Ąą', [[0, 1], [4, 5]]), ('ja', 'あい うえ', [])]:
                key = 'mapa-private-' + lang
                gold = dict(id=key, text=name, corpus='mapa', lang=lang,
                            spans=[[0, 5, '', 'PERSON', 'direct']])
                for folder, path in folders.items():
                    predicted = {'previous': [], 'camo': spans, 'competitor': [[0, 5]]}
                    row = gold if folder == 'corpora' else dict(
                        id=key, sha256=hashlib.sha256(name.encode()).hexdigest(), spans=predicted[folder])
                    with (path / 'mapa.jsonl').open('a') as stream:
                        print(json.dumps(row), file=stream)
            args = SimpleNamespace(names=['mapa'], **folders)
            report = diff.compare(args)
            encoded = json.dumps(report, ensure_ascii=False)
            self.assertNotIn('private', encoded)
            self.assertNotIn('Ää', encoded)
            self.assertEqual({group['language']: group['transitions'] for group in report['person']},
                             {'fi': {'complete->prefix': 1}, 'el': {'complete->suffix': 1},
                              'pl': {'complete->internal': 1}, 'ja': {'complete->complete': 1}})
            args.camo = args.competitor
            self.assertTrue(all(g['transitions'] == {'complete->covered': 1}
                                for g in diff.compare(args)['person']))
            previous = args.previous / 'mapa.jsonl'
            previous.write_text('')
            self.assertEqual(diff.compare(args)['counts'], {'missing': 4})
            previous.write_text(json.dumps(dict(id=key, sha256='bad', spans=[])))
            with self.assertRaises(ValueError):
                diff.compare(args)


if __name__ == '__main__':
    unittest.main()
