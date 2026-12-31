#!/usr/bin/env python3
# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0
"""Local OCR worker. stdout is a private, length-prefixed stream followed by TSV."""
import argparse
import math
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
    for (x, y, r, b), data in found:
        out.write(f'{x}\t{y}\t{r-x}\t{b-y}\t{len(data)}\t\n'.encode() + data)
    out.write(b'END\nlevel\tpage_num\tblock_num\tpar_num\tline_num\tword_num\tleft\ttop\twidth\theight\tconf\ttext\n')
    out.write(f'1\t1\t0\t0\t0\t0\t0\t0\t{image.width}\t{image.height}\t-1\t\n'.encode())
    for i, (line, (x, y, r, b), score, text) in enumerate(words, 1):
        out.write(f'5\t1\t1\t1\t{line}\t{i}\t{x}\t{y}\t{r-x}\t{b-y}\t{score}\t{text}\n'.encode())


if __name__ == '__main__':
    main()
