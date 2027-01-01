"""Evaluate frozen threshold overrides with and without recheck, including seam probes."""
import json
import statistics
import subprocess
import sys
import tempfile
from collections import Counter, defaultdict

from pbench.score import as_matrix, metrics_from_sums, score_doc

from ner_p0_grid import BINARY, PII, config, documents, model, native, offsets


def regex_ranges():
    result = defaultdict(list)
    with (PII / 'reports/v2/bench/regex_spans.jsonl').open() as f:
        for line in f:
            record = json.loads(line)
            result[record['id']].extend(record['spans'])
    return result


def byte_mask(rows):
    return {i for a, b, *_ in rows for i in range(a, b)}


def score(docs, regex, base, rows):
    corpora = defaultdict(list)
    losses = Counter()
    raw_losses = Counter()
    negatives = fp = direct = negative_docs = 0
    for doc, old, new in zip(docs, base, rows, strict=True):
        pos = offsets(doc.text)
        rev = {v: i for i, v in enumerate(pos)}
        extra = regex[doc.id]
        spans = [(rev[a], rev[b]) for a, b, *_ in new] + extra
        result, _ = score_doc(doc, spans)
        assert not result.error
        corpora[doc.corpus].append(result)
        fp += result.masked_chars - result.masked_in_labels
        direct += result.direct_protected
        if not doc.spans:
            negatives += result.masked_chars
            negative_docs += int(result.masked_chars > 0)
        lost = byte_mask(old) - byte_mask(new)
        if lost:
            covered = byte_mask((pos[a], pos[b]) for a, b in extra)
            for i in lost:
                types = {s.type for s in doc.spans if pos[s.start] <= i < pos[s.end]}
                key = '+'.join(sorted(types)) or 'outside'
                raw_losses[key] += 1
                if i not in covered:
                    losses[key] += 1
    macro = defaultdict(list)
    for corpus, scores in corpora.items():
        m = metrics_from_sums(as_matrix(scores).sum(axis=0))
        p, r = float(m['precision']), float(m['char_recall'])
        if corpus != 'piilo':
            macro['P'].append(p)
            macro['F1'].append(2 * p * r / (p + r) if p + r else 0)
            macro['F2'].append(float(m['f2']))
        macro['R'].append(r)
        macro['PD'].append(float(m['protected_direct']))
    return {**{k: round(statistics.mean(v), 6) for k, v in macro.items()},
            'direct': direct, 'FP': fp, 'negative_docs': negative_docs,
            'negative_FP': negatives, 'lost': losses, 'raw_lost': raw_losses}


def probe(cfg):
    with tempfile.NamedTemporaryFile('w') as f:
        json.dump(cfg, f)
        f.flush()
        subprocess.run([sys.executable, 'tests/ner_seam_probe.py', BINARY, f.name], check=True)


def compare(name, overrides):
    docs = documents()
    regex = regex_ranges()
    for enabled in (True, False):
        cfg = config(name)
        if not enabled:
            model(cfg)['recheck'] = {'enabled': False}
        base = None
        for thresholds in ({}, overrides):
            if thresholds:
                model(cfg)['thresholds'] = thresholds
            rows, seconds = native(cfg, [d.text for d in docs])
            if base is None:
                base = rows
                base_seconds = seconds
            metrics = score(docs, regex, base, rows)
            print(name, enabled, thresholds, round(seconds, 2), json.dumps(metrics), flush=True)
            if metrics['raw_lost']:
                # Coverage only. This does not resolve competing mask/redact actions.
                union = [old + new for old, new in zip(base, rows, strict=True)]
                combined = score(docs, regex, base, union)
                assert not combined['raw_lost']
                print(name, enabled, 'union', round(base_seconds + seconds, 2),
                      json.dumps(combined), flush=True)
            if enabled:
                probe(cfg)
            if not overrides:
                break


if __name__ == '__main__':
    compare(sys.argv[1], json.loads(sys.argv[2]))
