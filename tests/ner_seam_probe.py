# SPDX-License-Identifier: Apache-2.0
"""Run synthetic MiniLM seam probes with a native camo_exact_spans binary."""

import argparse
import json
import os
import subprocess
from pathlib import Path

from tokenizers import Tokenizer


POSITIONS = (0, 153, 181, 185, 186, 187, 188, 189, 190, 215, 217, 218, 219, 220, 376)
CASES = (
    ('Numer pacjenta: ABC-12345678.', 'ABC-12345678'),
    ('Adres: Lipowa 12.', 'Lipowa 12'),
    ('Test: abc.', 'abc'),
    ('John Smith lives in London.', 'John Smith'),
)


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('config', type=Path)
    args = parser.parse_args()
    model = json.loads(args.config.read_text())['ner']['models']['privaite']
    tokenizer = Tokenizer.from_file(str(args.config.parent / model['tokenizer']['path']))
    tokenizer.no_truncation()
    tokenizer.no_padding()
    documents = []
    for sentence, target in CASES:
        for prefix in POSITIONS:
            text = 'a ' * prefix + sentence
            length = len(tokenizer.encode(text, add_special_tokens=False).ids)
            text += ' a' * (650 - length)
            encoded = tokenizer.encode(text, add_special_tokens=False)
            assert len(encoded.ids) == 650
            if prefix == 376 and target == 'ABC-12345678':
                assert encoded.char_to_token(text.index(target)) == 380
            documents.append(text)
    output = subprocess.check_output(
        [args.binary], text=True, env=dict(os.environ, CAMOAI_CONFIG=str(args.config)),
        input=''.join(json.dumps(doc) + '\n' for doc in documents),
    ).splitlines()
    assert len(output) == len(documents)
    for group, (_, target) in enumerate(CASES):
        covered = []
        for i, prefix in enumerate(POSITIONS, group * len(POSITIONS)):
            start = documents[i].encode().index(target.encode())
            mask = {k for a, b, _ in json.loads(output[i]) for k in range(a, b)}
            if all(start + j in mask for j, c in enumerate(target.encode()) if c != 32):
                covered.append(prefix)
        print(target, len(covered), covered)
        if target == 'abc':
            assert not covered, 'negative control fully masked'
        if target == 'John Smith':
            assert len(covered) == len(POSITIONS), 'person control lost'


if __name__ == '__main__':
    main()
