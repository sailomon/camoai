# SPDX-License-Identifier: Apache-2.0
"""Opt-in macOS integration test. Run from repo root with a test-enabled build and local pilot assets."""
import concurrent.futures
import json
import os
from pathlib import Path
import re
import shutil
import subprocess
import tempfile


def main(tmp):
    assets = Path('build-assets/privaite').resolve()
    package = tmp / 'pilot.mlpackage'
    shutil.copytree(assets / 'pilot_ane_256.mlpackage', package)
    cache = tmp / 'cache'

    def scan(model=package, root=cache):
        config = tmp / (model.name + '.json')
        if not config.exists():
            config.write_text(json.dumps({'ner': {
                'model': str(model), 'backend': 'ane', 'max_tokens': 256,
                'config': str(assets / 'config.json'), 'tokenizer': str(assets / 'tokenizer.json'),
            }}))
        # scan exits with 1 when it detects sensitive data.
        proc = subprocess.run([
            'build/camoai', 'scan', '--file', 'tests/fixtures/performance_input.txt',
            '--config', config, '--json'], text=True, timeout=90, stdout=subprocess.PIPE,
            env=dict(os.environ, CAMOAI_TEST_COREML_CACHE=str(root)))
        assert proc.returncode in (0, 1)
        result = json.loads(re.sub(r'CAMO_[a-f0-9]+_', 'CAMO_', proc.stdout))
        assert result['ner_enabled'] and result['masked']
        return result

    unavailable = tmp / 'unavailable'
    unavailable.touch()
    expected = scan(root=unavailable)
    with concurrent.futures.ThreadPoolExecutor(2) as pool:
        assert list(pool.map(scan, [package, package])) == [expected, expected]
    compiled, = cache.glob('*/*.mlmodelc')
    assert cache.stat().st_mode & 0o077 == 0
    before = compiled.stat().st_mtime_ns
    assert scan() == scan(compiled) == expected
    assert compiled.stat().st_mtime_ns == before
    largest = max((p for p in compiled.rglob('*') if p.is_file()), key=lambda p: p.stat().st_size)
    with largest.open('r+b') as stream:
        byte = stream.read(1)[0]
        stream.seek(0)
        stream.write(bytes([byte ^ 1]))
    assert scan() == expected
    assert compiled.stat().st_mtime_ns != before or len(list(cache.glob('*/*.mlmodelc'))) > 1
    with (package / 'Manifest.json').open('a') as manifest:
        manifest.write('\n')
    assert scan() == expected
    assert len(list(cache.iterdir())) == 2


if __name__ == '__main__':
    with tempfile.TemporaryDirectory() as directory:
        main(Path(directory))
