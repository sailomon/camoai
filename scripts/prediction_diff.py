# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Compare two privaite-bench text runs without emitting document contents."""

import argparse
import hashlib
import json
import re
import sys
from collections import Counter, defaultdict
from pathlib import Path


TYPES = set('PERSON CONTACT ADDRESS GOV_ID FINANCIAL SECRET NETWORK_ID RECORD_ID '
            'DATE_OF_BIRTH DATE LOCATION ORGANIZATION AGE DEMOGRAPHIC OTHER'.split())


def records(path):
    seen = set()
    with path.open(encoding='utf-8') as stream:
        for line in stream:
            row = json.loads(line)
            key = row['id']
            if not isinstance(key, str) or not key or key in seen:
                raise ValueError('invalid or duplicate ID')
            seen.add(key)
            yield key, row


def load_predictions(folder, filename):
    rows = dict(records(folder / filename))
    for row in rows.values():
        if ('sha256' not in row
                or ('error' not in row and 'spans' not in row)):
            raise ValueError('invalid prediction')
    return rows


def mask(run, size):
    covered = bytearray(size)
    if 'error' not in run:
        for start, end, *_ in run['spans']:
            start, end = max(0, start), min(size, end)
            if end > start:
                covered[start:end] = b'\x01' * (end - start)
    return covered


def differences(doc, camo, other):
    text = doc['text']
    ours, theirs = mask(camo, len(text)), mask(other, len(text))
    for start, end, _, entity, kind in doc['spans']:
        if (entity not in TYPES or kind not in ('direct', 'quasi', 'neutral')
                or not 0 <= start < end <= len(text)):
            raise ValueError('invalid gold span')
        if kind == 'neutral':
            continue
        positions = [i for i in range(start, end) if not text[i].isspace()]
        if not positions or not all(theirs[i] for i in positions):
            continue
        hits = sum(ours[i] for i in positions)
        if hits == len(positions):
            continue
        if 'error' in camo:
            cause = 'system_error'
        elif not hits:
            cause = 'no_overlap'
        elif ours[positions[0]] and ours[positions[-1]]:
            cause = 'internal_gap'
        else:
            cause = 'short_boundary'
        yield entity, cause, start, end, kind, hits


def name_status(covered, positions):
    hits = [covered[i] for i in positions]
    if all(hits):
        return 'covered'
    if not any(hits):
        return 'complete'
    if hits[0] and hits[-1]:
        return 'internal'
    if not hits[0] and not hits[-1]:
        return 'both_edges'
    return 'suffix' if hits[0] else 'prefix'


def name_changes(doc, current, competitor, previous):
    text = doc['text']
    ours, theirs, prior = (mask(row, len(text)) for row in (current, competitor, previous))
    for start, end, _, entity, kind in doc['spans']:
        if entity != 'PERSON' or kind == 'neutral':
            continue
        positions = [i for i in range(start, end) if not text[i].isspace()]
        if positions and all(theirs[i] for i in positions):
            before = 'system_error' if 'error' in previous else name_status(prior, positions)
            after = 'system_error' if 'error' in current else name_status(ours, positions)
            yield start, end, before, after


def compare(args):
    baseline = getattr(args, 'previous', None)
    person = defaultdict(lambda: dict(previous=Counter(), current=Counter(),
                                      transitions=Counter(), cases=[]))
    groups = defaultdict(list)
    counts = Counter()
    for corpus in sorted(set(args.names)):
        if not re.fullmatch('[a-z0-9_]+', corpus):
            raise ValueError('invalid corpus')
        filename = corpus + '.jsonl'
        camo = load_predictions(args.camo, filename)
        other = load_predictions(args.competitor, filename)
        if not camo or not other:
            raise ValueError('empty predictions')
        previous = dict(records(baseline / filename)) if baseline else {}
        corpus_docs = 0
        for key, doc in records(args.corpora / filename):
            corpus_docs += 1
            if any(field not in doc for field in ('text', 'corpus', 'lang', 'spans')):
                raise ValueError('invalid corpus row')
            rows = camo.pop(key, None), other.pop(key, None)
            digest = hashlib.sha256(doc['text'].encode()).hexdigest()
            if any(row is not None and row['sha256'] != digest for row in rows):
                raise ValueError('stale predictions')
            prior = previous.pop(key, None)
            if prior is not None and prior['sha256'] != digest:
                raise ValueError('stale previous predictions')
            if None in rows or (baseline and prior is None):
                counts['missing'] += 1
                continue
            lang = doc['lang']
            if doc['corpus'] != corpus or not re.fullmatch('[a-zA-Z_-]{2,16}', lang):
                raise ValueError('invalid metadata')
            counts['paired'] += 1
            if 'error' in rows[1]:
                counts['competitor_errors'] += 1
            # Only pass through conventional benchmark IDs. Never copy free-form IDs.
            case = key if re.fullmatch(corpus + r'-[a-zA-Z0-9_#-]{1,120}', key) else (
                'sha256-' + hashlib.sha256(key.encode()).hexdigest())
            if baseline:
                case = 'sha256-' + hashlib.sha256(key.encode()).hexdigest()
            for entity, cause, start, end, kind, hits in differences(doc, *rows):
                status = 'partial' if hits else 'missed'
                counts[status] += 1
                groups[corpus, lang, entity, cause].append(dict(
                    id=case, start=start, end=end, kind=kind, status=status, masked_chars=hits))
            if baseline:
                for start, end, before, after in name_changes(doc, *rows, prior):
                    summary = person[corpus, lang]
                    summary['previous'][before] += 1
                    summary['current'][after] += 1
                    summary['transitions'][before + '->' + after] += 1
                    if before != 'covered' or after != 'covered':
                        summary['cases'].append(dict(id=case, start=start, end=end,
                                                     previous=before, current=after))
        if corpus_docs == 0:
            raise ValueError('empty corpus')
        if camo or other or previous:
            raise ValueError('unknown predictions')
    report = dict(counts=counts, groups=[
        dict(corpus=c, language=l, entity=e, cause=k, count=len(items), cases=items)
        for (c, l, e, k), items in sorted(groups.items())])
    if baseline:
        report['person'] = [dict(corpus=c, language=l, **summary)
                            for (c, l), summary in sorted(person.items())]
    return report


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('corpora', 'camo', 'competitor'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--previous', type=Path, help='Compare PERSON coverage with this earlier run')
    parser.add_argument('names', metavar='CORPUS', nargs='+')
    args = parser.parse_args()
    try:
        report = compare(args)
    except Exception:
        print('Invalid benchmark input. Check files, IDs, hashes, metadata and spans.', file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
