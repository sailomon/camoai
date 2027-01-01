#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run from the repo root with test binary, tessdata, model and handwriting.jpg."""
import base64
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont

sys.path.insert(0, str(Path('scripts').resolve()))
from media_ocr import ENGINES, recognize

saved_engines = dict(ENGINES)
try:
    def empty(image, args):
        return iter(())

    def fail(image, args):
        raise RuntimeError('unavailable')

    class Arguments:
        engines = ''
        retry_empty = True
        min_confidence = 0
        handwriting_model = '/model'

    ENGINES.update(empty=empty, fail=fail)
    for engines, ok in [('empty', True), ('empty,fail', False)]:
        Arguments.engines = engines
        try:
            result = recognize(None, Arguments())
        except ValueError:
            assert not ok
        else:
            assert ok and result == []
finally:
    ENGINES.clear()
    ENGINES.update(saved_engines)

binary, tessdata, model, sample = map(Path, sys.argv[1:])
with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    for name, target in [('tessdata', tessdata), ('handwriting.jpg', sample),
                         ('onnx', model / 'onnx'), ('tokenizer.json', model / 'tokenizer.json')]:
        (root / name).symlink_to(target.resolve())
    with Image.open(sample) as line:
        image = Image.new('RGB', (max(line.width, 640), line.height + 120), 'white')
        image.paste(line, (0, 120))
    ImageDraw.Draw(image).text((20, 10), 'Printed example', font=ImageFont.load_default(size=48), fill='black')
    mixed = root / 'mixed.png'
    image.save(mixed)
    command = [sys.executable, '-I', 'scripts/media_ocr.py', '--codes-v1', '--engines',
               'tesseract', '--tessdata', str(tessdata)]

    def rows(options):
        output = subprocess.check_output(command + options + [str(mixed), 'tsv'])
        return [row.split('\t', 11) for row in output.decode().splitlines() if row.startswith('5\t')]

    printed = rows([])
    combined = rows(['--handwriting-model', str(model.resolve())])
    assert any('Printed' in row[-1] for row in printed)
    assert combined[:len(printed)] == printed
    assert any('Brown' in row[-1] and int(row[7]) >= 100 for row in combined[len(printed):])
    subprocess.run([binary.resolve(), '--run_test=multimodal_ocr_handwriting'], check=True,
                   env=dict(os.environ, CAMOAI_HANDWRITING_DIR=directory))
    data = base64.b64decode((root / 'painted.b64').read_bytes())
    with Image.open(io.BytesIO(data)) as painted:
        assert painted.size == line.size
        assert painted.convert('L').crop((0, 10, line.width, line.height - 10)).getextrema()[1] < 10
