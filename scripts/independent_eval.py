# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Validate both splits or score one with the local scanner."""
import argparse
import json
import re
import subprocess
import unicodedata
from collections import Counter, defaultdict
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1] / 'tests' / 'independent'
LANGS = set('en pl de fr es ja zh pt'.split())
TAG = re.compile(r'\[(person|email):([^\[\]]+)\]')


def normalize(text):
    return ' '.join(unicodedata.normalize('NFKC', text).casefold().split())


def parse(line):
    lang, marked = line.split('\t')
    text = ''
    spans = {}
    cursor = 0
    for match in TAG.finditer(marked):
        text += marked[cursor:match.start()]
        label, value = match.groups()
        if not value.strip() or ('@' in value) != (label == 'email'):
            raise ValueError('invalid label')
        spans[len(text), len(text) + len(value)] = label
        text += value
        cursor = match.end()
    text += marked[cursor:]
    if lang not in LANGS or not text.strip() or '[' in text or ']' in text:
        raise ValueError('invalid annotation')
    return lang, text, spans


def validate(directory=ROOT, external=None):
    texts, values = set(), set()
    for split in ('dev', 'heldout'):
        coverage = defaultdict(set)
        for line in (directory / (split + '.tsv')).read_text(encoding='utf8').splitlines():
            lang, text, spans = parse(line)
            if normalize(text) in texts:
                raise ValueError('duplicate text')
            texts.add(normalize(text))
            coverage[lang].update(spans.values() or ['negative'])
            for start, end in spans:
                value = normalize(text[start:end])
                if value in values:
                    raise ValueError('duplicate entity')
                values.add(value)
        if any(coverage[lang] != {'negative', 'person', 'email'} for lang in LANGS):
            raise ValueError('incomplete language coverage')
    print(f'{len(texts)} unique cases, {len(values)} unique entities')
    if external is not None:
        files = sorted(p for p in external.glob('*.jsonl') if p.name != 'structured.jsonl')
        if not files:
            raise ValueError('no external corpora')
        for path in files:
            count = 0
            with path.open(encoding='utf8') as stream:
                for count, line in enumerate(stream, 1):
                    if normalize(json.loads(line)['text']) in texts:
                        raise ValueError(f'overlap in {path.name} row {count}')
            if not count:
                raise ValueError('empty corpus')
            print(path.name, count)


def parse_shard(value):
    try:
        index, count = (int(part) for part in value.split('/'))
    except (TypeError, ValueError):
        raise argparse.ArgumentTypeError('expected INDEX/COUNT')
    if count < 1 or not 1 <= index <= count:
        raise argparse.ArgumentTypeError('expected INDEX/COUNT with 1 <= INDEX <= COUNT')
    return index, count


def evaluate(binary, split, shard=None):
    from camoai_pbench import _align_masked_spans
    scores = defaultdict(Counter)
    lines = (ROOT / (split + '.tsv')).read_text(encoding='utf8').splitlines()
    if shard:
        index, count = shard
        lines = [line for position, line in enumerate(lines)
                 if position % count == index - 1]
    for line in lines:
        lang, text, gold = parse(line)
        # Inherit CAMOAI_CONFIG so every scan uses the chosen model and rules.
        proc = subprocess.run([binary, 'scan', '--stdin', '--json'], input=text,
                              capture_output=True, encoding='utf8', timeout=120)
        if proc.returncode not in (0, 1):
            raise SystemExit('Scan failed. Check CAMOAI_CONFIG and scanner settings.')
        result = json.loads(proc.stdout)
        if result['blocked']:
            raise RuntimeError('scan failed or blocked')
        found = {(a, b) for a, b, _ in _align_masked_spans(text, result['preview'])}
        if len(found) != result['masked'] + result['redacted']:
            raise RuntimeError('ambiguous mask alignment')
        for key in (lang, 'total'):
            scores[key].update(tp=len(found & gold.keys()), fp=len(found - gold.keys()),
                               fn=len(gold.keys() - found))
    print(json.dumps(scores, sort_keys=True))


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpora', type=Path)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--split', choices=['dev', 'heldout'], default='dev')
    parser.add_argument('--shard', type=parse_shard, metavar='INDEX/COUNT')
    args = parser.parse_args()
    if args.binary:
        evaluate(args.binary.resolve(), args.split, args.shard)
    if args.corpora or not args.binary:
        validate(external=args.corpora)
