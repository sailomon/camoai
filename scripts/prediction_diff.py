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


def compare(args):
    groups = defaultdict(list)
    counts = Counter()
    for corpus in sorted(set(args.names)):
        if not re.fullmatch('[a-z0-9_]+', corpus):
            raise ValueError('invalid corpus')
        filename = corpus + '.jsonl'
        camo, other = (dict(records(folder / filename)) for folder in (args.camo, args.competitor))
        for key, doc in records(args.corpora / filename):
            rows = camo.pop(key, None), other.pop(key, None)
            digest = hashlib.sha256(doc['text'].encode()).hexdigest()
            if any(row is not None and row['sha256'] != digest for row in rows):
                raise ValueError('stale predictions')
            if None in rows:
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
            for entity, cause, start, end, kind, hits in differences(doc, *rows):
                status = 'partial' if hits else 'missed'
                counts[status] += 1
                groups[corpus, lang, entity, cause].append(dict(
                    id=case, start=start, end=end, kind=kind, status=status, masked_chars=hits))
        if camo or other:
            raise ValueError('unknown predictions')
    return dict(counts=counts, groups=[
        dict(corpus=c, language=l, entity=e, cause=k, count=len(items), cases=items)
        for (c, l, e, k), items in sorted(groups.items())])


def main():
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('corpora', 'camo', 'competitor'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('names', metavar='CORPUS', nargs='+')
    args = parser.parse_args()
    try:
        report = compare(args)
    except (OSError, ValueError, TypeError, KeyError, AttributeError, RecursionError):
        print('Invalid benchmark input. Check files, IDs, hashes, metadata and spans.', file=sys.stderr)
        return 2
    print(json.dumps(report, sort_keys=True))
    return 0


if __name__ == '__main__':
    sys.exit(main())
