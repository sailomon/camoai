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


def _character_offsets(text):
    """Map UTF-8 byte offsets to Unicode code-point offsets, rejecting partial characters."""
    offsets = {0: 0}
    byte_offset = 0
    for index, char in enumerate(text):
        byte_offset += len(char.encode('utf-8'))
        offsets[byte_offset] = index + 1
    return offsets


def _labeled_predictions(text, result):
    raw = result.get('spans')
    if raw is None:
        raw = result.get('labeled_spans')
    if raw is None:
        return None
    if not isinstance(raw, list):
        raise RuntimeError('scan result spans must be a list')
    offsets = _character_offsets(text)
    predicted = []
    for item in raw:
        if not isinstance(item, dict):
            raise RuntimeError('scan result span must be an object')
        start, end = item.get('start'), item.get('end')
        label = item.get('label', item.get('class'))
        action = item.get('action')
        if (not isinstance(start, int) or not isinstance(end, int) or
                isinstance(start, bool) or isinstance(end, bool) or start < 0 or end <= start):
            raise RuntimeError('scan result span has invalid bounds')
        if start not in offsets or end not in offsets:
            raise RuntimeError('span offset is not on a UTF-8 character boundary')
        if not isinstance(label, str) or not label:
            raise RuntimeError('scan result span is missing a class label')
        if action is not None and action not in ('mask', 'redact'):
            continue
        predicted.append((offsets[start], offsets[end], label.lower()))
    return predicted


def _score_classes(gold, predicted, classes):
    by_boundary = defaultdict(list)
    for start, end, label in predicted:
        by_boundary[start, end].append(label.lower())
    events = []
    masked = {i for start, end, _ in predicted for i in range(start, end)}
    for index, ((start, end), expected) in enumerate(sorted(gold.items())):
        actual = expected.lower()
        classes[actual]  # Keep zero-count gold classes in the report.
        labels = by_boundary.get((start, end), [])
        if actual in labels:
            labels.remove(actual)
            metric = 'tp'
        else:
            metric = 'fn'
        classes[actual][metric] += 1
        if metric == 'fn' and all(i in masked for i in range(start, end)):
            metric = 'covered'
        events.append(f'{actual}:{metric}:{index}')
    for (start, end), labels in sorted(by_boundary.items()):
        for label in sorted(labels):
            classes[label]['fp'] += 1
            events.append(f'{label}:fp:{start}-{end}')
    return events


def evaluate(binary, split, shard=None, expect_ner=None):
    from camoai_pbench import _align_masked_spans_detailed
    import hashlib
    cases = {}
    scores = defaultdict(Counter)
    classes = defaultdict(Counter)
    coverage = Counter()
    ner_state = None
    labels_state = None
    merged_groups = merged_cases = 0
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
        if not isinstance(result, dict) or not isinstance(result.get('ner_enabled'), bool):
            raise RuntimeError('scan result is missing boolean ner_enabled')
        enabled = result['ner_enabled']
        if ner_state is None:
            ner_state = enabled
        elif enabled != ner_state:
            raise RuntimeError('inconsistent NER state across scan results')
        rules = result.get('rules', {})
        if not isinstance(rules, dict):
            raise RuntimeError('scan result rules must be an object')
        if not enabled and rules.get('ner', 0):
            raise RuntimeError('scan result reports NER rules while NER is disabled')
        if expect_ner is not None and enabled != expect_ner:
            expected = 'on' if expect_ner else 'off'
            actual = 'on' if enabled else 'off'
            raise RuntimeError(f'NER state mismatch: expected {expected}, got {actual}')
        if result['blocked']:
            raise RuntimeError('scan failed or blocked')
        predicted = _labeled_predictions(text, result)
        has_labels = predicted is not None
        if labels_state is None:
            labels_state = has_labels
        elif has_labels != labels_state:
            raise RuntimeError('inconsistent class labels across scan results')
        if has_labels:
            if len(predicted) != result['masked'] + result['redacted']:
                raise RuntimeError('labeled spans do not match masked and redacted counts')
            aligned, alignment = _align_masked_spans_detailed(text, result['preview'])
            if alignment.get('fallback'):
                raise RuntimeError('mask alignment used fallback diff')
            merged = alignment.get('merged', 0)
            if merged:
                merged_groups += merged
                merged_cases += 1
            preview_spans = {(a, b) for a, b, _ in aligned}
            predicted_chars = {i for start, end, _ in predicted for i in range(start, end)}
            preview_chars = {i for start, end in preview_spans for i in range(start, end)}
            if predicted_chars != preview_chars:
                raise RuntimeError('labeled spans do not match preview')
            if len(preview_spans) != result['masked'] + result['redacted'] - merged:
                raise RuntimeError('ambiguous mask alignment')
        else:
            aligned, alignment = _align_masked_spans_detailed(text, result['preview'])
            if alignment.get('fallback'):
                raise RuntimeError('mask alignment used fallback diff')
            merged = alignment.get('merged', 0)
            if merged:
                merged_groups += merged
                merged_cases += 1
            found = {(a, b) for a, b, _ in aligned}
            if len(found) != result['masked'] + result['redacted'] - merged:
                raise RuntimeError('ambiguous mask alignment')
            predicted = [(a, b, None) for a, b in found]
        found = {(a, b) for a, b, _ in predicted}
        missed = gold.keys() - found
        spurious = found - gold.keys()
        for key in (lang, 'total'):
            scores[key].update(tp=len(found & gold.keys()), fp=len(spurious),
                               fn=len(missed))
        if has_labels:
            case_id = hashlib.sha256(line.encode('utf8')).hexdigest()[:16]
            if case_id in cases:
                raise RuntimeError('duplicate evaluation case ID')
            cases[case_id] = _score_classes(gold, predicted, classes)
        gold_chars = {i for start, end in gold for i in range(start, end)}
        found_chars = {i for start, end in found for i in range(start, end)}
        shared_chars = gold_chars & found_chars
        coverage.update(tp=len(shared_chars), fp=len(found_chars - gold_chars),
                        fn=len(gold_chars - found_chars))
    if ner_state is None:
        raise RuntimeError('no cases evaluated')
    ordered_scores = {
        key: {name: int(scores[key][name]) for name in ('tp', 'fp', 'fn')}
        for key in sorted(scores)
    }
    coverage_counts = {name: int(coverage[name]) for name in ('tp', 'fp', 'fn')}
    coverage_counts['precision'] = (
        coverage_counts['tp'] / (coverage_counts['tp'] + coverage_counts['fp'])
        if coverage_counts['tp'] + coverage_counts['fp'] else None)
    coverage_counts['recall'] = (
        coverage_counts['tp'] / (coverage_counts['tp'] + coverage_counts['fn'])
        if coverage_counts['tp'] + coverage_counts['fn'] else None)
    report = {
        'split': split,
        'ner_enabled': ner_state,
        'expected_ner': expect_ner,
        'scores': ordered_scores,
        'coverage': coverage_counts,
        'class_labels_available': labels_state,
        'merged_groups': merged_groups,
        'merged_cases': merged_cases,
    }
    if labels_state:
        ordered_classes = {}
        for label in sorted(classes):
            counts = {name: int(classes[label][name]) for name in ('tp', 'fp', 'fn')}
            counts['precision'] = (counts['tp'] / (counts['tp'] + counts['fp'])
                                   if counts['tp'] + counts['fp'] else None)
            counts['recall'] = (counts['tp'] / (counts['tp'] + counts['fn'])
                                if counts['tp'] + counts['fn'] else None)
            ordered_classes[label] = counts
        report['classes'] = ordered_classes
        report['cases'] = cases
    if shard:
        report['shard'] = f'{shard[0]}/{shard[1]}'
    print(json.dumps(report, sort_keys=True))
    return report


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--corpora', type=Path)
    parser.add_argument('--binary', type=Path)
    parser.add_argument('--split', choices=['dev', 'heldout'], default='dev')
    parser.add_argument('--shard', type=parse_shard, metavar='INDEX/COUNT')
    parser.add_argument('--expect-ner', choices=['on', 'off'],
                        help='fail unless the effective NER state matches')
    args = parser.parse_args()
    expected_ner = {'on': True, 'off': False}.get(args.expect_ner)
    if args.binary:
        evaluate(args.binary.resolve(), args.split, args.shard,
                 expect_ner=expected_ner)
    if args.corpora or not args.binary:
        validate(external=args.corpora)
