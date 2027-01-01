"""Run from repo root with local Release binaries and Privaite assets.

python3 tests/ner_documents.py BASELINE CANDIDATE [--bench]
"""

import argparse
import json
from pathlib import Path
import statistics
import subprocess
import tempfile
import time

from ner_overlap import CONFIG, TOKENIZER


def offsets(data):
    lines = subprocess.check_output(['build/camo_ner_tokens', TOKENIZER], input=data)
    return [int(line.split()[2]) for line in lines.splitlines()]


def document(prefix, value, suffix='.', padding=376, length=650, fill='a'):
    head = (fill + ' ') * padding + prefix
    data = (head + value + suffix).encode()
    data += (' ' + fill).encode() * (length - len(offsets(data)))
    starts = offsets(data)
    start = len(head.encode())
    if len(starts) != length or starts[padding + len(offsets(prefix.encode()))] != start:
        raise ValueError('Unexpected token count or entity position')
    return data, set(range(start, start + len(value.encode())))


def scan(binary, data):
    result = subprocess.run([binary, 'scan', '--stdin', '--config', CONFIG, '--json'],
                            input=data, stdout=subprocess.PIPE)
    if result.returncode != 1:
        result.check_returncode()
    report = json.loads(result.stdout)
    if report['blocked'] or not report['ner_enabled']:
        raise RuntimeError('Expected an unblocked NER scan')
    return report['spans']


def protected(spans, label=None):
    return {i for span in spans if span['action'] in ('mask', 'redact')
            and (label is None or span['label'] == label)
            for i in range(span['start'], span['end'])}


def check(binaries):
    cases = [('record_id', document('Numer pacjenta: ', code, padding=index - 4))
             for index in (190, 253, 380, 412, 443)
             for code in ('ABC-12345678', 'XYZ-87654321', 'AB123456')]
    cases += [('address', document('Mój adres to ul. ', 'Lipowa 12', ', 00-001 Warszawa.')),
              ('person', document('Nazywam się ', 'Jan Kowalski')),
              (None, document('Numer pacjenta: ', 'brak')),
              (None, document('Wersja programu: ', 'ABC-12345678'))]
    pair, first = document('Numer pacjenta: ', 'XYZ-87654321', '. Numer pacjenta: AB123456.')
    second = pair.index(b'AB123456')
    cases.append(('record_id', (pair, first | set(range(second, second + 8)))))
    failures = lost = 0
    for number, (label, (data, expected)) in enumerate(cases):
        before, after = [scan(binary, data) for binary in binaries]
        missing = protected(before) - protected(after)
        lost += len(missing)
        covered = protected(after, label)
        ok = expected <= covered if label else not covered
        if label == 'record_id':
            ok = ok and covered == expected
        if missing or not ok:
            failures += 1
            print(number, label, 'lost', len(missing), 'covered', len(expected & covered))
    print(len(cases), 'cases, failures', failures, 'lost bytes', lost)
    if failures:
        raise SystemExit(1)


def bench(binaries):
    fixture = Path('tests/fixtures/performance_input.txt').read_bytes()
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'input.txt'
        for size in ('fixture', 450, 460, 640, 650, 666):
            samples = {binary: [] for binary in binaries}
            cold = {binary: [] for binary in binaries}
            data = fixture if size == 'fixture' else document(
                'Numer pacjenta: ', 'ABC-12345678', length=size)[0]
            path.write_bytes(data)
            for trial in range(4):
                # Fresh processes include startup and model loading. Vary the document
                # between trials, keeping the same bytes for both binaries.
                fresh = fixture + f'\n{trial}'.encode() if size == 'fixture' else document(
                    'Numer pacjenta: ', f'ABC-{12345678 + trial}', length=size)[0]
                for binary in binaries[::1 if trial % 2 == 0 else -1]:
                    start = time.perf_counter()
                    scan(binary, fresh)
                    cold[binary].append((time.perf_counter() - start) * 1000)
                    result = json.loads(subprocess.check_output([
                        binary, 'benchmark', '--config', CONFIG, '--json', '--file', str(path),
                        '--iterations', '20', '--warmup', '4']))
                    if result['blocked'] or not result['ner']:
                        raise RuntimeError('Invalid benchmark')
                    samples[binary].append(result['p50_us'] / 1000)
            for binary in binaries:
                print(size, binary, 'repeat / fresh ms', round(statistics.median(samples[binary]), 3),
                      round(statistics.median(cold[binary]), 2), flush=True)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('binaries', nargs=2)
    parser.add_argument('--bench', action='store_true')
    args = parser.parse_args()
    (bench if args.bench else check)(args.binaries)
