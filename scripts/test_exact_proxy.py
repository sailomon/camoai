# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Exercise the installed-adapter code path with a real test proxy and mock provider."""
import json
import os
import re
import sys

from camoai_pbench import System, _align_masked_spans_detailed, _exact_scores


def main():
    os.environ['CAMOAI_BENCH_EXACT_PROXY'] = sys.argv[1]
    street = 'Rue Bleue, Apt 5'
    text = street + ', Paris'
    expected = [(0, 16, 'direct'), (18, 23, 'direct')]
    system = System(config={'patterns': {
        'street': {'literal': street}, 'city': {'literal': 'Paris'},
        'tokyo': {'literal': '東京'},
        'secret': {'literal': '秘密', 'action': 'redact'},
    }})
    try:
        def recorded_trace():
            lines = system.trace.read_text().splitlines()
            if len(lines) != 1:
                raise AssertionError(f'Expected one proxy trace record, got {len(lines)}')
            return json.loads(lines[0])

        def check_boundaries(case, lang, forwarded_pattern, decisions, expected_spans):
            forwarded = system.payload([{'role': 'user', 'content': case}], lang)[0]['content']
            if not forwarded_pattern.fullmatch(forwarded):
                raise AssertionError(f'Unexpected forwarded masking: {forwarded!r}')
            if system.detect(case, lang) != expected_spans:
                raise AssertionError(f'Incorrect Unicode/token span mapping for {case!r}')
            record = recorded_trace()
            expected_record = [len(case.encode('utf-8')),
                               len(forwarded.encode('utf-8')), decisions]
            if record != expected_record:
                raise AssertionError(f'Unexpected proxy span record: {record} != {expected_record}')

        forwarded = system.payload([{'role': 'user', 'content': text}], 'fr')[0]['content']
        guessed, report = _align_masked_spans_detailed(text, forwarded)
        if not report['ambiguous'] or guessed == expected:
            raise AssertionError('Expected ambiguous delimiter alignment')
        if system.detect(text, 'fr') != expected:
            raise AssertionError('Exact scoring lost part of the street address')
        check_boundaries('😀東京秘密😀', 'ja',
                         re.compile(r'😀CAMO_[A-Za-z0-9]+_\[REDACTED\]😀'),
                         [[4, 10, False], [10, 16, True]],
                         [(1, 3, 'direct'), (3, 5, 'direct')])
        check_boundaries('a東京b秘密c', 'ja',
                         re.compile(r'aCAMO_[A-Za-z0-9]+_b\[REDACTED\]c'),
                         [[1, 7, False], [8, 14, True]],
                         [(1, 3, 'direct'), (4, 6, 'direct')])
        check_boundaries('秘密', 'ja', re.compile(r'\[REDACTED\]'),
                         [[0, 6, True]], [(0, 2, 'direct')])
        check_boundaries('東京', 'ja', re.compile(r'CAMO_[A-Za-z0-9]+_'),
                         [[0, 6, False]], [(0, 2, 'direct')])
        if system.detect('😀 秘密', 'ja') != [(2, 4, 'direct')]:
            raise AssertionError('Incorrect Unicode redaction range')
        for trace in ('', '[11,15,[[5,11,false]]]', '[11,15,[[5,11,true]]]\n' * 2):
            system.trace.write_text(trace)
            try:
                _exact_scores('😀 秘密', '😀 [REDACTED]', system.trace)
            except RuntimeError:
                continue
            raise AssertionError('Accepted inconsistent proxy metadata')
        if system.detect('hello', 'en'):
            raise AssertionError('Reused stale decisions')
    finally:
        system.teardown()


if __name__ == '__main__':
    main()
