#!/usr/bin/env python3
"""Exercise both discarded halves with deterministic BIO logits and no recheck."""

import argparse
import json
import os
from pathlib import Path
import subprocess
import tempfile

import numpy as np
import onnx
from onnx import TensorProto, helper, numpy_helper
from tokenizers import Tokenizer


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('config', type=Path)
    parser.add_argument('--enabled', action='store_true')
    args = parser.parse_args()
    config = json.loads(args.config.read_text())
    options, = config['ner']['models'].values()
    tokenizer = Tokenizer.from_file(options['tokenizer']['path'])
    tokenizer.no_truncation()
    tokenizer.no_padding()
    # Unique surfaces keep downstream repeat recovery out of the assertion.
    words = sorted(w[1:] for w in tokenizer.get_vocab() if w.startswith('▁') and
                   len(w) == 5 and w[1:].isascii() and w[1:].isalpha() and w.islower())
    text = ' '.join(words[:444])
    assert len(tokenizer.encode(text, add_special_tokens=False).ids) == 444
    labels = json.loads(Path(options['config']).read_text())['id2label']
    ids = {tag: int(i) for i, tag in labels.items()}
    logits = np.zeros((1, 256, len(ids)), dtype=np.float32)
    logits[:, :, ids['O']] = 10

    def emit(index, tag, strength=20):
        logits[0, index + 1, ids[tag]] = strength

    # The same predictions repeat 190 tokens later in the second window.
    emit(5, 'B-CONTACT')
    emit(6, 'I-CONTACT')
    emit(230, 'B-SECRET')
    emit(231, 'I-SECRET')
    emit(234, 'I-CONTACT')  # orphan
    emit(237, 'B-CONTACT')
    emit(238, 'I-CONTACT', 10.5)  # weak continuation
    emit(241, 'B-DATE')  # allow
    emit(244, 'B-CONTACT')
    emit(54, 'B-SECRET')  # conflicting active label
    emit(253, 'B-CONTACT')  # truncated at the window edge
    graph = helper.make_graph([
        helper.make_node('Constant', [], ['values'], value=numpy_helper.from_array(logits)),
        helper.make_node('Shape', ['input_ids'], ['ends']),
        helper.make_node('Slice', ['values', 'starts', 'ends'], ['logits']),
    ], 'overlap', [helper.make_tensor_value_info('input_ids', TensorProto.INT64, [1, None])],
        [helper.make_tensor_value_info('logits', TensorProto.FLOAT, [1, None, len(ids)])],
        [numpy_helper.from_array(np.array([0, 0], dtype=np.int64), 'starts')])
    with tempfile.TemporaryDirectory() as directory:
        model = Path(directory) / 'probe.onnx'
        onnx.save(helper.make_model(graph, ir_version=9,
                  opset_imports=[helper.make_opsetid('', 17)]), model)
        options.pop('fallback_model', None)
        options.update(model=str(model), backend='auto', recheck={'enabled': False})
        path = model.with_suffix('.json')
        path.write_text(json.dumps(config))
        output = subprocess.check_output([args.binary], input=json.dumps(text) + '\n',
                                         text=True, env=dict(os.environ, CAMOAI_CONFIG=str(path)))
    spans = json.loads(output)
    expected = [[25, 34, 'mask'], [270, 274, 'redact'], [1220, 1224, 'redact'],
                [2100, 2109, 'redact'], [2120, 2124, 'mask'],
                [2135, 2144, 'mask'], [2170, 2174, 'mask'], [2215, 2219, 'mask']]
    if args.enabled:
        expected[2:2] = [[975, 984, 'mask'], [1150, 1159, 'redact']]
    assert spans == expected, spans


if __name__ == '__main__':
    main()
