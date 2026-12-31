# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0
"""Run the production media inspector and compare with fixed synthetic ground truth."""
import argparse
import json
import os
from pathlib import Path
import shutil
import subprocess
import tempfile

from PIL import Image, ImageChops

FIXTURES = Path(__file__).resolve().parents[1] / 'tests' / 'fixtures'
TRUTH = {'clean.png': 'Invoice total 42 EUR Thank you',
         'invoice.png': 'Invoice for alice@example.org Total 42 EUR',
         'invoice.jpg': 'Invoice for alice@example.org Total 42 EUR',
         'blank.png': ''}


def distance(left, right):
    row = list(range(len(right) + 1))
    for i, a in enumerate(left, 1):
        prev, row = row, [i]
        for j, b in enumerate(right, 1):
            row.append(min(row[-1] + 1, prev[j] + 1, prev[j-1] + (a != b)))
    return row[-1]


def recognize(path):
    stdout = subprocess.check_output(['tesseract', path, 'stdout'], timeout=30)
    return ' '.join(stdout.decode().split())


def run(root, binary):
    clean = Image.open(FIXTURES / 'ocr_clean.jpg')
    invoice = Image.open(FIXTURES / 'ocr_invoice.jpg')
    shutil.copyfile(FIXTURES / 'ocr_invoice.jpg', root / 'invoice.jpg')
    clean.save(root / 'clean.png')
    invoice.save(root / 'invoice.png')
    Image.new('RGB', clean.size, 'white').save(root / 'blank.png')
    for name, last in [('clean', clean), ('second', invoice)]:
        clean.save(root / (name + '.pdf'), save_all=True, append_images=[last], resolution=150,
                   creationDate=None, modDate=None)
    clean.save(root / 'metadata.pdf', save_all=True, append_images=[invoice], resolution=150,
               title='bob@example.org', creationDate=None, modDate=None)
    (root / 'broken.pdf').write_bytes(b'%PDF-1.4\ntruncated')
    subprocess.run([binary, '--run_test=multimodal_ocr_benchmark'], check=True, timeout=150,
                   env=dict(os.environ, CAMOAI_OCR_BENCH_DIR=str(root)))
    errors = hits = false_positives = leaks = 0
    for name, expected in TRUTH.items():
        actual = recognize(root / name)
        errors += distance(expected, actual)
        sensitive = 'alice@example.org' in expected
        detected = 'alice@example.org' in actual
        hits += sensitive and detected
        false_positives += detected and not sensitive
        if sensitive:
            after = recognize(root / ('out-' + name))
            leaks += 'alice@example.org' in after
            if 'Total 42 EUR' not in after:
                raise RuntimeError(f'{name}: lost non-sensitive text')
    # Independent reference region in the checked-in invoice, exclusive right/bottom.
    output = Image.open(root / 'out-invoice.png').convert('RGB')
    if output.crop((217, 47, 523, 81)).getbbox():
        raise RuntimeError('email pixels remain')
    diff = ImageChops.difference(invoice, output)
    diff.paste('black', (215, 45, 525, 83))
    if diff.getbbox():
        raise RuntimeError('unexpected changes outside email region')
    print(json.dumps(dict(images=len(TRUTH), cer=errors / sum(map(len, TRUTH.values())),
                          email_recall=hits / 2, false_positives=false_positives,
                          residual_emails=leaks, pdf_cases=4)))
    if hits != 2 or false_positives or leaks:
        raise SystemExit(1)


if __name__ == '__main__':
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--binary', default='build/camo_core_tests')
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory), parser.parse_args().binary)
