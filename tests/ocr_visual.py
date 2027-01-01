#!/usr/bin/env python3
# SPDX-License-Identifier: Apache-2.0
"""Run from the repository root with the test executable and tessdata directory."""
import base64
import io
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont
from skimage.data import astronaut

sys.path.insert(0, str(Path('scripts').resolve()))
from media_ocr import identity_document


def document(text):
    return identity_document([(1, None, 99, word) for word in text.split()])


assert document('DOWÓD OSOBISTY Nazwisko Imiona')
assert document('P<UTOSAMPLE<<ALICE<<<<<<<<<<<<')
assert document('I<UTOSAMPLE<<ALICE<<<<<<<<<<<<<<<<<<')
assert document('I<UTOABC1234567<<<<<<<<<<<<<<<')
assert document('DOWÓD OSOBISTY PESEL DATA WAŻNOŚCI')
assert document('P<UTO SAMPLE<<ALICE <<<<<<<<<<<<')
assert not document('print abc << value')
assert not identity_document([(1, None, 99, 'P<UTOSAMPLE'), (2, None, 99, '<<ALICE<<<<<<<<<<<<')])
assert not document('Passport application')
assert not document('Invoice Surname Date of Birth')

with tempfile.TemporaryDirectory() as directory:
    root = Path(directory)
    (root / 'tessdata').symlink_to(Path(sys.argv[2]).resolve())
    Image.fromarray(astronaut()).save(root / 'face.png')
    card = Image.new('RGB', (800, 420), 'white')
    card.save(root / 'blank.png')
    ImageDraw.Draw(card).multiline_text((40, 40), 'IDENTITY CARD\nSURNAME\nDATE OF BIRTH',
                                       fill='black', font=ImageFont.load_default(size=48), spacing=20)
    card.save(root / 'card.png')
    subprocess.run([sys.argv[1], '--run_test=multimodal_ocr_visual'], check=True,
                   env=dict(os.environ, CAMOAI_VISUAL_DIR=directory))

    def result(name):
        data = base64.b64decode((root / (name + '.b64')).read_bytes())
        return Image.open(io.BytesIO(data)).convert('RGB')

    assert result('card').getbbox() is None
    assert result('face').crop((190, 80, 250, 140)).getbbox() is None
    assert result('face').getbbox() is not None
    assert result('blank').getextrema() == ((255, 255),) * 3
