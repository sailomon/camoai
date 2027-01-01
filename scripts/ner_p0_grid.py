"""Native MiniLM threshold experiment. Run from repository root with pbench on PYTHONPATH."""
import json
import os
import subprocess
import sys
import tempfile
import time
from collections import Counter, defaultdict
from pathlib import Path

import pyarrow.parquet as pq
from pbench.corpus import read_jsonl
from tokenizers import Tokenizer

PII = Path('../pii-ner')
BENCH = Path.home() / '.cache/privaite-bench/corpora'
MODELS = ['privaite-ft', 'pii-minilm-v7', 'pii-minilm-v9', 'pii-minilm-v10']
BINARY = 'build/camo_exact_spans'


def config(name):
    return json.loads((PII / f'camoai-{name}-ane.json').read_text())


def model(cfg):
    return cfg['ner']['models']['privaite']


def native(cfg, texts):
    with tempfile.NamedTemporaryFile('w') as f:
        json.dump(cfg, f)
        f.flush()
        payload = ''.join(json.dumps(t, ensure_ascii=False) + '\n' for t in texts)
        start = time.monotonic()
        out = subprocess.check_output([BINARY], input=payload, text=True,
                                      env=dict(os.environ, CAMOAI_CONFIG=f.name))
        rows = list(map(json.loads, out.splitlines()))
        assert len(rows) == len(texts)
        return rows, time.monotonic() - start


def validation(docs):
    spec = model(config(MODELS[1]))
    tok = Tokenizer.from_file(spec['tokenizer']['path'])
    labels = json.loads(Path(spec['config']).read_text())['id2label']
    seen = {tuple(tok.encode(d.text, add_special_tokens=False).ids) for d in docs}
    data = {}
    for source in ('gretel_en', 'gretel_fin', 'nemotron', 'openpii', 'structured_synth'):
        count = 0
        for row in pq.read_table(PII / f'data/v8/val/{source}.parquet').to_pylist():
            ids = tuple(row['input_ids'][1:-1])
            if ids in seen or len(ids) < 12 or -100 in row['labels'][1:-1]:
                continue
            text = tok.decode(list(ids))
            enc = tok.encode(text, add_special_tokens=False)
            if tuple(enc.ids) != ids:
                continue
            gold = defaultdict(set)
            for (a, b), y in zip(enc.offsets, row['labels'][1:-1], strict=True):
                cls = labels[str(y)][2:]
                if spec['actions'].get(cls) in ('mask', 'redact'):
                    gold[cls].update(i for i in range(a, b) if not text[i].isspace())
            seen.add(ids)
            data[text] = gold
            count += 1
            if count == 100:
                break
    return data


def offsets(text):
    result = [0]
    for c in text:
        result.append(result[-1] + len(c.encode()))
    return result


def coverage(text, spans):
    rev = {v: i for i, v in enumerate(offsets(text))}
    return {i for a, b, *_ in spans for i in range(rev[a], rev[b])}


def fit(name, data):
    cfg = config(name)
    spec = model(cfg)
    assert spec['threshold'] == .5 and not spec.get('thresholds')
    support = Counter(k for g in data.values() for k in g if g[k])
    print(name, len(data), support, flush=True)
    baseline = None

    def evaluate(thresholds, cls=None):
        spec['thresholds'] = thresholds
        rows, _ = native(cfg, data)
        masks = [coverage(t, r) for t, r in zip(data, rows, strict=True)]
        tp = fp = lost = hits = 0
        for i, (t, m) in enumerate(zip(data, masks)):
            gold = set().union(*data[t].values())
            tp += len(m & gold)
            fp += sum(not t[j].isspace() for j in m - gold)
            if baseline is not None:
                lost += len(baseline[i] - m)
                hits += bool((m - baseline[i]) & data[t].get(cls, set()))
        print(name, thresholds, tp, fp, lost, hits, flush=True)
        return masks, tp, fp, lost, hits

    baseline, tp0, fp0, _, _ = evaluate({})
    chosen = {}
    for cls, action in spec['actions'].items():
        if action not in ('mask', 'redact') or support[cls] < 15:
            continue
        best = 0
        for value in (.45, .35, .25, .6):
            _, tp, fp, lost, hits = evaluate({cls: value}, cls)
            gain = tp - tp0 - 2 * max(0, fp - fp0)
            if not lost and hits >= 2 and gain > best:
                chosen[cls], best = value, gain
    if chosen:
        _, tp, fp, lost, _ = evaluate(chosen)
        if lost or tp - tp0 <= 2 * max(0, fp - fp0):
            chosen = {}
    print('PROFILE', name, json.dumps(chosen), flush=True)
    return chosen


def documents():
    docs = [d for p in sorted(BENCH.glob('*.jsonl')) if p.stem != 'structured'
            for d in read_jsonl(p)]
    assert len(docs) == 1607
    return docs


if __name__ == '__main__':
    data = validation(documents())
    for name in sys.argv[1:] or MODELS:
        fit(name, data)
