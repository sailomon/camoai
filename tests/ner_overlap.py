"""Run from repo root: python3 tests/ner_overlap.py [build/camoai]

Requires the local Privaite assets and Release camo_ner_tokens. Run once
per binary to compare the same inputs for 64 and 32 tokens of overlap.
"""

import argparse
import json
import subprocess


CONFIG = 'examples/camoai.ner_regex.apple-6p.example.json'
TOKENIZER = 'build-assets/privaite/tokenizer.json'


def probe(name, position):
    # Position is the zero-based index of the first name piece.
    prefix = 'a ' * (position - 4) + 'Nazywam się '
    data = (prefix + name + '.' + ' a' * 90).encode()
    start = len(prefix.encode())
    end = start + len(name.encode())
    output = subprocess.check_output(['build/camo_ner_tokens', TOKENIZER], input=data)
    offsets = [int(line.split()[2]) for line in output.splitlines()]
    if offsets[position] != start or offsets[position + 1] >= end:
        raise ValueError('Tokenizer drift moved the entity away from the boundary')
    expected = {i for i in range(start, end) if data[i] != 32}
    return data, expected


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binary', nargs='?', default='build/camoai')
    args = parser.parse_args()
    timing = json.loads(subprocess.check_output([
        args.binary, 'benchmark', '--config', CONFIG, '--json', '--file',
        'tests/fixtures/performance_input.txt', '--iterations', '40', '--warmup', '5',
    ]))
    if not timing['ner'] or timing['blocked']:
        raise RuntimeError('Expected an unblocked benchmark with NER enabled')
    print({key: timing[key] for key in ('p50_us', 'p95_us', 'throughput_per_s')})

    failures = []
    total = complete = exact = 0
    # First two seams for each stride, including both starts and exclusive ends.
    edges = sorted({i * stride + edge for stride in (190, 222)
                    for i in range(2) for edge in (stride, 254)})
    for edge in edges:
        for name in ('Jan Kowalski', 'Anna Wiśniewska'):
            data, expected = probe(name, edge - 1)
            scan = subprocess.run([
                args.binary, 'scan', '--stdin', '--config', CONFIG, '--json',
            ], input=data, stdout=subprocess.PIPE)
            # scan returns 1 for findings.
            if scan.returncode != 1:
                scan.check_returncode()
            result = json.loads(scan.stdout)
            covered = {i for span in result['spans'] if span['action'] == 'mask'
                       and span['label'] == 'person' for i in range(span['start'], span['end'])
                       if data[i] != 32}
            total += 1
            complete += expected <= covered
            exact += expected == covered
            # The reference model sometimes absorbs the final period.
            allowed = expected | {max(expected) + 1}
            if (not expected <= covered <= allowed or result['blocked']
                    or result['regex_matches'] or not result['ner_enabled']):
                failures.append((edge, name, len(expected - covered), len(covered - expected)))
    print(f'Full coverage: {complete}/{total}, exact non-space bytes: {exact}/{total}')
    if failures:
        raise SystemExit(f'Edge, name, missed bytes, extra bytes: {failures}')
    if total - exact > 2:
        raise SystemExit('More than two punctuation errors (64-token baseline)')


if __name__ == '__main__':
    main()
