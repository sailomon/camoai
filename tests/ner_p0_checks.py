"""Run with PYTHONPATH=../privaite-bench:scripts and the pii-ner environment."""
import contextlib
import io
import unittest
from unittest.mock import patch

from pbench.corpus import Doc, Span

import ner_p0_grid as grid
from ner_p0_score import score


class Calibration(unittest.TestCase):
    def test_loss_before_and_after_regex(self):
        docs = [Doc('x', 'sample', 'pl', 'ąęa', [Span(0, 2, 'name', 'PERSON', 'direct')])]
        result = score(docs, {'x': [[0, 1]]}, [[[0, 4]]], [[[4, 5]]])
        self.assertEqual(result['raw_lost'], {'PERSON': 4})
        self.assertEqual(result['lost'], {'PERSON': 2})
        self.assertEqual(result['FP'], 1)
        self.assertEqual(result['R'], .5)

    def test_selection(self):
        data = {f'abcd{i}': {'PERSON': {0, 1}, 'SECRET': set()} for i in range(15)}
        data['abcd0']['SECRET'].add(2)
        spec = {'threshold': .5, 'actions': {'PERSON': 'mask', 'SECRET': 'redact'}}

        def predictions(cfg, texts):
            params = grid.model(cfg)['thresholds']
            self.assertNotIn('SECRET', params)
            spans = {None: [0, 1], .45: [0, 2], .35: [0, 4], .25: [1, 2], .6: [0, 1]}
            return [[spans[params.get('PERSON')]] for _ in texts], 0

        with patch.object(grid, 'config', return_value={'ner': {'models': {'privaite': spec}}}), \
                patch.object(grid, 'native', predictions), contextlib.redirect_stdout(io.StringIO()):
            self.assertEqual(grid.fit('test', data), {'PERSON': .45})


if __name__ == '__main__':
    unittest.main()
