# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0
"""Run from the checkout with the optional OCR dependencies installed."""
import argparse
import os
from pathlib import Path
import subprocess
import sys
import tempfile

from PIL import Image, ImageDraw, ImageFont
import zxingcpp as zx


def symbol(fmt, data):
    raster = zx.write_barcode_to_image(zx.create_barcode(data, fmt), scale=4)
    code = Image.frombytes('L', (raster.shape[1], raster.shape[0]), bytes(raster))
    page = Image.new('RGB', (1200, 600), 'white')
    page.paste(code, (80, 90))
    assert zx.read_barcodes(page)[0].bytes == data
    return page


def run(root, args):
    (root / 'tessdata').symlink_to(args.tessdata.resolve())
    secret = b'alice@example.org'
    clean = symbol(zx.QRCode, b'public')
    qr = symbol(zx.QRCode, secret)
    linear = symbol(zx.Code128, secret)
    clean.save(root / 'clean.png')
    Image.init()
    clean.save(root / 'clean.pdf')
    qr.save(root / 'qr.png')
    linear.save(root / 'linear.png')
    linear.save(root / 'linear.pdf')
    clean.save(root / 'second.pdf', save_all=True, append_images=[qr])
    symbol(zx.QRCode, b'bad\x00data').save(root / 'binary.png')
    image = Image.new('RGB', (800, 200), '#cccccc')
    ImageDraw.Draw(image).text((40, 60), secret.decode(), font=ImageFont.truetype(args.font, 48), fill='#999999')
    image.save(root / 'contrast.png')
    import pymupdf as pdf
    with pdf.open() as doc:
        page = doc.new_page(width=600, height=300)
        page.insert_text((30, 60), 'PUBLIC', fontsize=24)
        page.insert_text((30, 130), secret.decode(), fontsize=24)
        doc.set_metadata({'title': secret.decode()})
        doc.embfile_add('hidden', secret)
        doc.save(root / 'text.pdf')
        page = doc.new_page(width=800, height=400)
        page.insert_image(page.rect, filename=str(root / 'qr.png'))
        page.insert_text((400, 300), secret.decode(), fontsize=24)
        doc.save(root / 'mixed.pdf')
    alpha = Image.new('RGBA', image.size, (0, 0, 0, 0))
    ImageDraw.Draw(alpha).text((40, 60), secret.decode(), font=ImageFont.truetype(args.font, 48), fill='black')
    alpha.save(root / 'transparent.png')
    image.convert('RGBA').save(root / 'opaque.png')
    command = [sys.executable, '-I', 'scripts/media_ocr.py', '--codes-v1', '--tessdata',
               str(root / 'missing'), str(root / 'contrast.png'), 'tsv']
    assert secret in subprocess.check_output(command, timeout=30)
    assert subprocess.run(command + ['--engines', 'tesseract'], stderr=subprocess.DEVNULL, timeout=30).returncode
    subprocess.run([args.binary, '--run_test=multimodal_ocr_codes'], check=True,
                   env=dict(os.environ, CAMOAI_CODES_DIR=str(root)))
    for name in ['qr', 'linear']:
        assert not zx.read_barcodes(Image.open(root / f'out-{name}.png'))
    for name in ['text', 'mixed', 'second', 'linear', 'clean']:
        path = root / f'out-{name}.pdf'
        assert secret not in path.read_bytes()
        from pypdf import PdfReader
        assert all(not page.extract_text() for page in PdfReader(path).pages)
        with pdf.open(path) as doc, pdf.open(root / f'{name}.pdf') as original:
            assert not doc.embfile_count() and not doc.metadata['title']
            assert [p.rect for p in doc] == [p.rect for p in original]
            for i, page in enumerate(doc):
                assert not page.get_text()
                png = root / 'check.png'
                page.get_pixmap(matrix=pdf.Matrix(2, 2)).save(png)
                payloads = [code.bytes for code in zx.read_barcodes(Image.open(png))]
                assert secret not in payloads
                if name in ('second', 'clean') and i == 0:
                    assert b'public' in payloads
                text = subprocess.check_output(['tesseract', str(png), 'stdout', '--tessdata-dir', str(args.tessdata)])
                assert b'alice' not in text.lower() and b'example' not in text.lower()
                if name in ('text', 'mixed') and i == 0:
                    assert b'PUBLIC' in text
    masked = Image.open(root / 'out-contrast.png').convert('RGB')
    assert masked.size == image.size and masked.getpixel((0, 0)) == (204,) * 3
    assert all(masked.getpixel((x, y)) == (0, 0, 0) for x in range(image.width) for y in range(image.height)
               if image.getpixel((x, y))[0] < 180)


if __name__ == '__main__':
    parser = argparse.ArgumentParser()
    parser.add_argument('--binary', default='build/camo_core_tests')
    parser.add_argument('--tessdata', type=Path, required=True)
    parser.add_argument('--font', default='DejaVuSans.ttf')
    with tempfile.TemporaryDirectory() as directory:
        run(Path(directory), parser.parse_args())
