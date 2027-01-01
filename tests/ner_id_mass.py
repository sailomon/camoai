# SPDX-License-Identifier: Apache-2.0
"""Check CAMOAI_EXPERIMENT_ID_MASS with a temporary constant-logit ONNX model."""

import argparse
import json
import os
import subprocess
import tempfile
from pathlib import Path

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper


def fixture(path):
    # O wins neither ID vote. Only the sum of compatible votes exceeds 0.5.
    logits = np.log(np.array([0.35, 0.40, 0.25], dtype=np.float32))
    nodes = [
        helper.make_node('Constant', [], ['values'], value=numpy_helper.from_array(logits)),
        helper.make_node('Shape', ['input_ids'], ['dims']),
        helper.make_node('Constant', [], ['classes'], value=numpy_helper.from_array(np.array([3], dtype=np.int64))),
        helper.make_node('Concat', ['dims', 'classes'], ['shape'], axis=0),
        helper.make_node('Expand', ['values', 'shape'], ['logits']),
    ]
    inputs = [helper.make_tensor_value_info(name, TensorProto.INT64, [1, None])
              for name in ('input_ids', 'attention_mask')]
    output = helper.make_tensor_value_info('logits', TensorProto.FLOAT, [1, None, 3])
    graph = helper.make_graph(nodes, 'id_mass', inputs, [output])
    onnx.save(helper.make_model(graph, opset_imports=[helper.make_opsetid('', 14)], ir_version=8), path)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('config', type=Path, help='MiniLM config providing tokenizer and architecture')
    parser.add_argument('--enabled', action='store_true')
    args = parser.parse_args()
    model = json.loads(args.config.read_text())['ner']['models']['privaite']
    metadata = json.loads((args.config.parent / model['config']).read_text())
    model['tokenizer']['path'] = str((args.config.parent / model['tokenizer']['path']).resolve())
    model.pop('fallback_model', None)
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory)
        model.update(backend='cpu', config=str(path / 'config.json'), model=str(path / 'model.onnx'),
                     threshold=0.5, recheck={'enabled': False})
        fixture(model['model'])
        for winner, peer in [('mask', 'mask'), ('redact', 'redact'), ('allow', 'mask'), ('mask', 'allow'),
                             ('mask', 'redact'), ('block', 'block'), ('mask', 'block'), ('block', 'mask')]:
            model['actions'] = {'RECORD_ID': winner, 'GOV_ID': peer}
            config = path / 'test.json'
            config.write_text(json.dumps({'ner': {'models': {'privaite': model}}}))
            for boundary in ('B', 'I'):
                metadata['id2label'] = {'0': 'O', '1': 'B-RECORD_ID', '2': boundary + '-GOV_ID'}
                Path(model['config']).write_text(json.dumps(metadata))
                output = subprocess.check_output([args.binary], text=True, input='"ABC"\n',
                                                 env=dict(os.environ, CAMOAI_CONFIG=str(config)))
                pooled = args.enabled and boundary == 'B' and winner == peer and winner in ('mask', 'redact')
                expected = [[0, 3, winner]] if pooled else []
                assert json.loads(output) == expected, (winner, peer, boundary, output)


if __name__ == '__main__':
    main()
