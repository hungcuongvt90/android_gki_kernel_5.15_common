"""Fetch and verify the complete pinned Android compiler, including cache hits."""
import hashlib
import json
import os
from pathlib import Path, PurePosixPath
import shutil
import stat
import subprocess
import sys
import tarfile

HERE = Path(__file__).resolve().parent
PINS = json.loads((HERE / 'inputs.json').read_text())


def sha256(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(4 * 1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def tree_digest(root):
    rows = []
    for directory, dirs, files in os.walk(root, followlinks=False):
        for name in dirs + files:
            path = Path(directory, name)
            if path.is_symlink():
                rows.append([path.relative_to(root).as_posix(), 'symlink', 0o777,
                             hashlib.sha256(os.readlink(path).encode()).hexdigest()])
            elif path.is_file():
                rows.append([path.relative_to(root).as_posix(), 'file',
                             stat.S_IMODE(path.stat().st_mode), sha256(path)])
    return hashlib.sha256(json.dumps(sorted(rows), ensure_ascii=True,
                                    separators=(',', ':')).encode()).hexdigest()


def install(target):
    if not target.exists():
        archive = target.with_suffix('.tar.gz')
        url = ('https://android.googlesource.com/platform/prebuilts/clang/host/linux-x86/'
               '+archive/' + PINS['clang_commit'] + '/' + PINS['clang_directory'] + '.tar.gz')
        subprocess.run(['curl', '--fail', '--location', '--retry', '5', '--retry-all-errors',
                        '--output', str(archive), url], check=True)
        # Validate the paths before extraction; the complete extracted tree
        # must then match the previously verified content manifest.
        with tarfile.open(archive, 'r:gz') as stream:
            for member in stream:
                path = PurePosixPath(member.name)
                if path.is_absolute() or '..' in path.parts:
                    raise ValueError('Unsafe compiler archive path')
                if not (member.isdir() or member.isfile() or member.issym()):
                    raise ValueError('Unexpected compiler archive entry')
                if member.issym():
                    destination = (target / path.parent / member.linkname).resolve()
                    if not destination.is_relative_to(target.resolve()):
                        raise ValueError('Compiler symlink leaves toolchain tree')
        target.mkdir(parents=True)
        subprocess.run(['tar', '-xzf', str(archive), '-C', str(target)], check=True)
        archive.unlink()
    actual = tree_digest(target)
    if actual != PINS['clang_content_sha256']:
        raise ValueError('Compiler contents differ from pinned Android Clang: ' + actual)
    print('PASS complete pinned compiler contents:', actual, flush=True)
    subprocess.run([target / 'bin/clang', '--version'], check=True)


if __name__ == '__main__':
    install(Path(sys.argv[1]).resolve())
