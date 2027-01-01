#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0
"""Local OCR worker. stdout is a private, length-prefixed stream followed by TSV."""
import argparse
from itertools import groupby
import math
import re
import sys
import unicodedata

from PIL import Image, ImageOps


def enhance(image):
    # Photometric operations only. All coordinates refer to the original raster.
    gray = ImageOps.grayscale(image)
    if gray.getextrema()[1] - gray.getextrema()[0] < 180:
        gray = ImageOps.autocontrast(gray)
    if sum(gray.histogram()[:128]) > gray.width * gray.height / 2:
        gray = ImageOps.invert(gray)
    return gray


def tesseract(image, args):
    import tesserocr as tess
    if not hasattr(args, 'api'):
        args.api = tess.PyTessBaseAPI(path=args.tessdata, lang=args.lang)
    api = args.api
    try:
        api.SetImage(image)
        if not api.Recognize():
            raise ValueError()
        it = api.GetIterator()
        if it is None:
            raise ValueError()
        line = 0
        for word in tess.iterate_level(it, tess.RIL.WORD):
            if word.Empty(tess.RIL.WORD):
                continue
            line += int(word.IsAtBeginningOf(tess.RIL.TEXTLINE))
            text = word.GetUTF8Text(tess.RIL.WORD)
            if text.strip():
                yield line, word.BoundingBox(tess.RIL.WORD), word.Confidence(tess.RIL.WORD), text
    finally:
        api.Clear()
        api.ClearAdaptiveClassifier()


def rectangle(points, image):
    xs, ys = zip(*points)
    return (max(0, math.floor(min(xs))), max(0, math.floor(min(ys))),
            min(image.width, math.ceil(max(xs)) + 1), min(image.height, math.ceil(max(ys)) + 1))


def rapidocr(image, args):
    import numpy as np
    from rapidocr_onnxruntime import RapidOCR
    if not hasattr(args, 'rapid'):
        args.rapid = RapidOCR()
    rows, _ = args.rapid(np.asarray(image.convert('RGB')))
    for line, (points, text, score) in enumerate(rows or [], 1):
        yield line, rectangle(points, image), float(score) * 100, text


ENGINES = {'tesseract': tesseract, 'rapidocr': rapidocr}


def recognize(image, args):
    uncertain = []
    for name in args.engines.split(','):
        try:
            words = list(ENGINES[name](image, args))
            if not words and (args.retry_empty or uncertain):
                continue
            for _, (x, y, r, b), score, text in words:
                if not (0 <= x < r <= image.width and 0 <= y < b <= image.height
                        and 0 <= score <= 100 and text.strip()
                        and not any(c in text for c in '\t\r\n\0')):
                    raise ValueError()
            if any(word[2] < args.min_confidence for word in words):
                # Preserve potential detections even if the second pass misses them.
                uncertain.extend(words)
                continue
            return uncertain + words
        except Exception:
            continue
    raise ValueError('OCR unavailable')


def codes(image):
    import zxingcpp
    for code in zxingcpp.read_barcodes(image, return_errors=True):
        if not code.valid or not code.bytes or any(unicodedata.category(c) == 'Cc' and c not in '\r\n\t'
                                                   for c in code.bytes.decode('utf-8')):
            raise ValueError('invalid code')
        p = code.position
        box = rectangle([(v.x, v.y) for v in (p.top_left, p.top_right, p.bottom_left, p.bottom_right)], image)
        yield box, code.bytes


def identity_document(words):
    text = ' '.join(word[3] for word in words).upper()
    # Keep MRZ candidates on one OCR line. Allow some lost trailing fillers
    # but never join unrelated prose across the page around a << operator.
    for _, line in groupby(words, key=lambda word: word[0]):
        compact = ''.join(''.join(word[3].split()) for word in line).upper()
        if 20 <= len(compact) <= 44 and re.fullmatch(
                r'[PIAC][A-Z<][A-Z]{3}[A-Z<]{2,36}<<[A-Z<]{3,}|'
                r'[IAC][A-Z<][A-Z]{3}[A-Z0-9<]{9}[0-9<][A-Z0-9<]*<<[A-Z0-9<]*', compact):
            return True
    if not re.search(r'\b(?:DOW[ÓO]D OSOBISTY|IDENTITY CARD|PASZPORT|PASSPORT)\b', text):
        return False
    fields = (r'NAZWISKO|SURNAME', r'IMI[ĘE]|IMIONA|GIVEN NAMES?',
              r'DATA URODZENIA|DATE OF BIRTH', r'OBYWATELSTWO|NATIONALITY',
              r'PESEL', r'DATE OF EXPIRY|DATA WA[ŻZ]NO[ŚS]CI')
    return sum(bool(re.search(r'\b(?:' + field + r')\b', text)) for field in fields) >= 2


def face_boxes(image, args):
    import cv2
    import numpy as np
    if not hasattr(args, 'faces'):
        args.faces = cv2.CascadeClassifier(cv2.data.haarcascades + 'haarcascade_frontalface_default.xml')
        if args.faces.empty():
            raise ValueError('face detector unavailable')
    gray = image.convert('L')
    gray.thumbnail((1600, 1600))
    sx, sy = image.width / gray.width, image.height / gray.height
    pixels = cv2.equalizeHist(np.asarray(gray))
    for x, y, w, h in args.faces.detectMultiScale(pixels, 1.1, 5, minSize=(24, 24)):
        # Extend beyond the classifier window to cover the edges of the face.
        yield rectangle([((x - .2*w)*sx, (y - .25*h)*sy),
                         ((x + 1.2*w)*sx, (y + 1.2*h)*sy)], image)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument('input')
    parser.add_argument('format', choices=['tsv'])
    parser.add_argument('--codes-v1', required=True, action='store_true')
    parser.add_argument('--engines', default='tesseract,rapidocr')
    parser.add_argument('--tessdata', default='/usr/share/tesseract-ocr/5/tessdata')
    parser.add_argument('--lang', default='eng')
    parser.add_argument('--min-confidence', type=float, default=0)
    parser.add_argument('--retry-empty', action='store_true')
    parser.add_argument('--visual-pii', action='store_true')
    parser.add_argument('--no-enhance', action='store_true')
    args = parser.parse_args()
    engines = args.engines.split(',')
    if (len(set(engines)) != len(engines) or not set(engines) <= ENGINES.keys()
            or not 0 <= args.min_confidence <= 100):
        raise ValueError()
    if args.input != '@pool-v1':
        return process(args.input, args, sys.stdout.buffer)
    import io
    import struct
    stream = sys.stdin.buffer
    while header := stream.read(8):
        serial, length = struct.unpack('!II', header)
        if not 0 < length <= 64 * 1024 * 1024:
            raise ValueError()
        with io.BytesIO(stream.read(length)) as src, io.BytesIO() as dst:
            if src.getbuffer().nbytes != length:
                raise EOFError()
            process(src, args, dst)
            sys.stdout.buffer.write(struct.pack('!II', serial, dst.tell()))
            sys.stdout.buffer.write(dst.getbuffer())
            sys.stdout.buffer.flush()


def process(source, args, out):
    with Image.open(source, formats=['PNG', 'JPEG', 'TIFF', 'BMP', 'GIF', 'WEBP']) as src:
        if (src.width * src.height > 20000000 or getattr(src, 'n_frames', 1) != 1
                or src.getexif().get(274, 1) != 1):
            raise ValueError()
        # Dropping alpha can turn visible text into a uniform raster. The
        # recipient's background is unknown, so require opaque pixels.
        if src.has_transparency_data and src.convert('RGBA').getchannel('A').getextrema()[0] < 255:
            raise ValueError('transparent image')
        image = src.convert('RGB')
    found = list(codes(image))
    words = recognize(image if args.no_enhance else enhance(image), args)
    if args.visual_pii:
        boxes = [(0, 0, image.width, image.height)] if identity_document(words) else face_boxes(image, args)
        for x, y, r, b in boxes:
            out.write(f'VISUAL\t{x}\t{y}\t{r-x}\t{b-y}\t0\t\n'.encode())
    for (x, y, r, b), data in found:
        out.write(f'{x}\t{y}\t{r-x}\t{b-y}\t{len(data)}\t\n'.encode() + data)
    out.write(b'VISUAL-END\n' if args.visual_pii else b'END\n')
    out.write(b'level\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n')
    out.write(f'1\t1\t0\t0\t0\t0\t0\t0\t{image.width}\t{image.height}\t-1\t\n'.encode())
    for i, (line, (x, y, r, b), score, text) in enumerate(words, 1):
        out.write(f'5\t1\t1\t1\t{line}\t{i}\t{x}\t{y}\t{r-x}\t{b-y}\t{score}\t{text}\n'.encode())


if __name__ == '__main__':
    main()
