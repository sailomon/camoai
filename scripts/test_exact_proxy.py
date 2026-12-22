# SPDX-FileCopyrightText: 2026 sailomon
# SPDX-License-Identifier: Apache-2.0

"""Exercise the installed-adapter code path with a real test proxy and mock provider."""
import os
import sys

from camoai_pbench import System, _align_masked_spans_detailed, _exact_scores


def main():
    os.environ['CAMOAI_BENCH_EXACT_PROXY'] = sys.argv[1]
    street = 'Rue Bleue, Apt 5'
    text = street + ', Paris'
    expected = [(0, 16, 'direct'), (18, 23, 'direct')]
    system = System(config={'patterns': {
        'street': {'literal': street}, 'city': {'literal': 'Paris'},
        'secret': {'literal': '秘密', 'action': 'redact'},
    }})
    try:
        forwarded = system.payload([{'role': 'user', 'content': text}], 'fr')[0]['content']
        guessed, report = _align_masked_spans_detailed(text, forwarded)
        if not report['ambiguous'] or guessed == expected:
            raise AssertionError('Expected ambiguous delimiter alignment')
        if system.detect(text, 'fr') != expected:
            raise AssertionError('Exact scoring lost part of the street address')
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
