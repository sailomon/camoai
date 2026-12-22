# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Compare exact plain-text masking decisions with B21 alignment, one JSON string per line."""
import argparse
import json
import subprocess
import sys

from camoai_pbench import _align_masked_spans_detailed


def compare(text, decisions):
    raw = text.encode('utf-8')
    spans = []
    parts = []
    cursor = position = 0
    for start, end, action in decisions:
        if not cursor <= start < end <= len(raw):
            raise ValueError('Invalid span order or bounds')
        gap = raw[cursor:start].decode('utf-8')
        begin = position + len(gap)
        position = begin + len(raw[start:end].decode('utf-8'))
        spans.append([begin, position, action])
        # B21 only needs the token boundaries. Keep mapping values out of the pipe.
        parts.extend((gap, '[REDACTED]' if action == 'redact' else 'CAMO_aaa_'))
        cursor = end
    parts.append(raw[cursor:].decode('utf-8'))
    aligned, report = _align_masked_spans_detailed(text, ''.join(parts))
    exact = {i for a, b, _ in spans for i in range(a, b)}
    guessed = {i for a, b, _ in aligned for i in range(a, b)}
    return dict(spans=spans, reconstructed=[[a, b] for a, b, _ in aligned],
                character_delta=len(exact ^ guessed), ambiguous=report['ambiguous'],
                fallback=report['fallback'])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary')
    parser.add_argument('--test', action='store_true')
    args = parser.parse_args()
    cases = [
        ('😀 東京 / 秘密', [[2, 4, 'mask'], [7, 9, 'redact']]),
        ('AliceBob', [[0, 5, 'mask'], [5, 8, 'mask']]),
        ('Alice / Bob / Alice', [[0, 5, 'mask'], [8, 11, 'mask'], [14, 19, 'mask']]),
        ('Alice / x / Bob', [[0, 9, 'mask'], [12, 15, 'mask']]),
        ('', []),
    ]
    records = cases if args.test else ((json.loads(line), None) for line in sys.stdin)
    command = [args.binary] + (['--test'] if args.test else [])
    with subprocess.Popen(command, stdin=subprocess.PIPE, stdout=subprocess.PIPE, text=True) as proc:
        for text, expected in records:
            print(json.dumps(text), file=proc.stdin, flush=True)
            result = compare(text, json.loads(proc.stdout.readline()))
            if args.test:
                ambiguous = text == 'Alice / x / Bob'
                reconstructed = [span[:2] for span in expected]
                if ambiguous:
                    reconstructed = [[0, 5], [8, 15]]
                elif text == 'AliceBob':
                    reconstructed = [[0, 8]]
                if (result['spans'] != expected or result['reconstructed'] != reconstructed
                        or result['character_delta'] != (6 if ambiguous else 0)
                        or result['ambiguous'] != ambiguous or result['fallback']):
                    raise ValueError(result)
            print(json.dumps(result), flush=True)
        proc.stdin.close()
        return proc.wait()


if __name__ == '__main__':
    sys.exit(main())
