# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""B44. Feed synthetic requests to the local exact-span test binary."""
import argparse
import json
from pathlib import Path
import statistics
import subprocess
import tempfile
import time

ROOT = Path(__file__).resolve().parents[1]
VARIANTS = ('all', 'regex', 'model', 'context', 'repeated', 'inflection', 'recheck')
# One request per tuple. Brackets delimit gold spans within a fragment.
CASES = (
    ('Route to [dev@example.org] via [192.0.2.31].',),
    ('patient id: [ABC123459]',),
    ('smtp_secret=[x99redstone]',),
    ('smtp_secret=[orange]',),
    ('Pani [Anna Kowalska] mieszka w [Warszawie]. Wczoraj rozmawiała z [Anną Kowalską] o projekcie.',),
    ('password=[tangerine2026]',),
    ('Reviewed by [Ada Thompson] in [London].',),
    ('My name is [Jan Kowalski].', '[Kowalski].cpp', '[Kowalskiego].cpp'),
    ('My name is [Anna Korhonen].', 'branch = [Korhonen]', 'branch = [Korhosen]'),
    ('Author: [Anna Nowak]', 'SELECT [Nowaka] FROM reports'),
    ('In 2020 the Supreme Court issued a ruling.',),
    ('version 1.2.3 released on 2025-03-24',),
    ('git tag Stable --force',),
)


def decode(fragment):
    text = ''
    gold = set()
    for index, part in enumerate(fragment.replace(']', '[').split('[')):
        if index % 2:
            gold.update(range(len(text), len(text) + len(part)))
        text += part
    return text, gold


def score(text, gold, spans):
    offsets = {0: 0}
    size = 0
    for index, char in enumerate(text, 1):
        size += len(char.encode())
        offsets[size] = index
    predicted = set()
    for start, end, action in spans:
        if action not in ('mask', 'redact') or start >= end:
            raise ValueError('invalid test span')
        predicted.update(range(offsets[start], offsets[end]))
    return len(gold & predicted), len(predicted), len(gold)


def config(off):
    settings = json.loads((ROOT / 'examples/camoai.ner.privaite.example.json').read_text())
    model = settings['ner']['models']['privaite']
    base = ROOT / 'examples'
    for spec, field in ((model, 'model'), (model, 'fallback_model'),
                        (model, 'config'), (model['tokenizer'], 'path')):
        if field in spec:
            spec[field] = str((base / spec[field]).resolve())
    model['recheck'] = {'enabled': off != 'recheck', 'margin': 0.3}
    if off == 'model':
        del settings['ner']
    settings['privacy'] = {'repeated_mentions': True}
    settings['cache'] = {'enabled': False}
    return settings


def measure(binary, off, repeats):
    requests = [[decode(part) for part in case] for case in CASES]
    lines = [json.dumps([text for text, _ in parts]) + '\n' for parts in requests]
    durations = []
    with tempfile.TemporaryDirectory() as directory:
        path = Path(directory) / 'config.json'
        path.write_text(json.dumps(config(off)))
        with subprocess.Popen([binary, '--ablate', off], stdin=subprocess.PIPE, stdout=subprocess.PIPE,
                              text=True, env={'CAMOAI_CONFIG': str(path)}) as proc:
            for run in range(repeats + 1):
                counts = []
                for line, parts in zip(lines, requests):
                    start = time.perf_counter_ns()
                    proc.stdin.write(line)
                    proc.stdin.flush()
                    replies = [proc.stdout.readline() for _ in parts]
                    if run:
                        durations.append((time.perf_counter_ns() - start) / 1e6)
                    if not all(replies):
                        raise RuntimeError(f'{off} failed, check ONNX support and model files')
                    counts.extend(score(text, gold, json.loads(reply))
                                  for (text, gold), reply in zip(parts, replies))
                if run and counts != previous:
                    raise RuntimeError(f'inconsistent quality in {off}')
                previous = counts
            proc.stdin.close()
            if proc.wait():
                raise RuntimeError(f'{off} failed')
    hits, predicted, expected = map(sum, zip(*counts))
    return {'precision_pct': 100 * hits / predicted, 'recall_pct': 100 * hits / expected,
            'median_ms': statistics.median(durations), 'mean_ms': statistics.mean(durations)}


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', type=Path, default=ROOT / 'build/camo_exact_spans')
    parser.add_argument('--repeats', type=int, default=10)
    args = parser.parse_args()
    if args.repeats < 1:
        parser.error('positive repeats required')
    rows = {off: measure(args.binary, off, args.repeats) for off in VARIANTS}
    report = {off: {key: round(value, 4) for key, value in row.items()} for off, row in rows.items()}
    for off in VARIANTS[1:]:
        report[off]['delta'] = {key: round(value - rows['all'][key], 4) for key, value in rows[off].items()}
    print(json.dumps({'requests_per_pass': len(CASES), 'passes': args.repeats, 'results': report}, indent=2))


if __name__ == '__main__':
    main()
