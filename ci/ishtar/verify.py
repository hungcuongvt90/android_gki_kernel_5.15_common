"""Prepare the ROM config and verify ABI, module trust and source provenance."""
import hashlib
import json
from pathlib import Path
import re
import subprocess
import sys

HERE = Path(__file__).resolve().parent
ROOT = HERE.parent.parent
PINS = json.loads((HERE / 'inputs.json').read_text())


def require(value, message):
    if not value:
        raise ValueError(message)


def digest(path):
    h = hashlib.sha256()
    with path.open('rb') as stream:
        for chunk in iter(lambda: stream.read(4 * 1024 * 1024), b''):
            h.update(chunk)
    return h.hexdigest()


def configuration(text):
    result = {}
    for line in text.splitlines():
        if line.startswith('CONFIG_'):
            name, value = line.split('=', 1)
            result[name] = value
        elif match := re.fullmatch(r'# (CONFIG_\w+) is not set', line):
            result[match[1]] = 'n'
    return result


def inputs():
    for name in ('base.config', 'original-signing.der'):
        require(digest(HERE / name) == PINS[name + '_sha256'], 'Original ROM input differs: ' + name)
    require(digest(HERE / 'abi-symbols.json') == PINS['baseline_abi_sha256'], 'ROM ABI input differs')
    require(re.search(r'^SUBLEVEL = 194$', (ROOT / 'Makefile').read_text(), re.M),
            'Real 5.15.194 source required')
    for name, pin in PINS['patched_source_files'].items():
        require(digest(ROOT / name) == pin, 'Reviewed tethering source differs: ' + name)
    return json.loads((HERE / 'abi-symbols.json').read_text())


def prepare(out, artifacts):
    expected = inputs()
    require(not (out / '.config').exists(), 'Use a fresh object directory')
    require(not subprocess.check_output(['git', 'diff', '--name-only', 'HEAD'], cwd=ROOT, text=True),
            'Build source must match the checked-out commit')
    names = {line.strip() for path in (ROOT / 'android').glob('abi_gki_aarch64*')
             if not path.suffix for line in path.read_text().splitlines()
             if line.strip() and not line.lstrip().startswith(('#', '[', '<'))}
    require(names == set(expected), 'Complete original GKI allowlist required')
    (HERE / 'abi_symbollist.raw').write_text('\n'.join(sorted(names)) + '\n')
    subprocess.run(['openssl', 'x509', '-inform', 'DER', '-in', HERE / 'original-signing.der',
                    '-out', HERE / 'original-signing.pem'], check=True)
    (out / '.config').write_bytes((HERE / 'base.config').read_bytes())
    subprocess.run([ROOT / 'scripts/config', '--file', out / '.config',
                    '--set-str', 'SYSTEM_TRUSTED_KEYS', HERE / 'original-signing.pem',
                    '--set-str', 'UNUSED_KSYMS_WHITELIST', HERE / 'abi_symbollist.raw',
                    '--set-str', 'LOCALVERSION', '-android13-8-ishtar',
                    '--disable', 'LTO_CLANG_FULL',
                    '--enable', 'LTO_CLANG_THIN', '--enable', 'WQ_POWER_EFFICIENT_DEFAULT'], check=True)
    source = {'revision': subprocess.check_output(['git', 'rev-parse', 'HEAD'], cwd=ROOT, text=True).strip(),
              'tree': subprocess.check_output(['git', 'rev-parse', 'HEAD^{tree}'], cwd=ROOT, text=True).strip(),
              'android_baseline_commit': PINS['commit'], 'android_baseline_tree': PINS['source_git_tree'],
              'original_user_branch': PINS['original_branch_revision'],
              'toolchain_commit': PINS['clang_commit'], 'toolchain_content_sha256': PINS['clang_content_sha256']}
    (artifacts / 'source.json').write_text(json.dumps(source, sort_keys=True, indent=2) + '\n')
    print('PASS pinned source, original config/certificate and complete ABI inputs', flush=True)


def inspect_config(out, artifacts):
    original = configuration((HERE / 'base.config').read_text())
    current = configuration((out / '.config').read_text())
    changes = {name: [original.get(name), current.get(name)]
               for name in original.keys() | current.keys() if original.get(name) != current.get(name)}
    allowed = {'CONFIG_CC_CAN_LINK', 'CONFIG_CC_CAN_LINK_STATIC', 'CONFIG_UAPI_HEADER_TEST',
               'CONFIG_PAHOLE_VERSION', 'CONFIG_SYSTEM_TRUSTED_KEYS', 'CONFIG_UNUSED_KSYMS_WHITELIST',
               'CONFIG_WQ_POWER_EFFICIENT_DEFAULT', 'CONFIG_LTO_CLANG_FULL', 'CONFIG_LTO_CLANG_THIN',
               'CONFIG_LOCALVERSION'}
    (artifacts / 'config-changes.json').write_text(json.dumps(changes, sort_keys=True, indent=2) + '\n')
    require(set(changes) <= allowed, 'Unreviewed config changes: ' + str(sorted(set(changes) - allowed)))
    required = {'CONFIG_WQ_POWER_EFFICIENT_DEFAULT': 'y', 'CONFIG_LTO_CLANG_THIN': 'y',
                'CONFIG_LTO_CLANG_FULL': 'n', 'CONFIG_CFI_CLANG': 'y', 'CONFIG_CFI_PERMISSIVE': 'n',
                'CONFIG_MODVERSIONS': 'y', 'CONFIG_MODULE_SIG': 'y', 'CONFIG_MODULE_SIG_PROTECT': 'y',
                'CONFIG_DEBUG_INFO_BTF': 'y', 'CONFIG_LOCALVERSION': '"-android13-8-ishtar"',
                'CONFIG_LOCALVERSION_AUTO': 'y', 'CONFIG_MODULE_SCMVERSION': 'y',
                'CONFIG_SYSTEM_TRUSTED_KEYS': json.dumps(str(HERE / 'original-signing.pem')),
                'CONFIG_UNUSED_KSYMS_WHITELIST': json.dumps(str(HERE / 'abi_symbollist.raw'))}
    for name, value in required.items():
        require(current.get(name) == value, 'Required configuration differs: ' + name)
    print('PASS ThinLTO, original CFI/module trust, idle workqueues and bounded config changes', flush=True)
    return changes


def verify(out, artifacts):
    expected = {name: int(crc, 16) for name, crc in inputs().items()}
    changes = inspect_config(out, artifacts)
    actual = {}
    for line in (out / 'Module.symvers').read_text().splitlines():
        fields = line.split()
        require(len(fields) in (4, 5), 'Module.symvers format')
        crc, name = int(fields[0], 16), fields[1]
        require(name not in actual or actual[name] == crc, 'Inconsistent symbol version: ' + name)
        actual[name] = crc
    external = set(PINS['external_abi_symbols'])
    missing = sorted(expected.keys() - external - actual.keys())
    changed = {name: [hex(expected[name]), hex(actual[name])]
               for name in expected.keys() & actual.keys() if expected[name] != actual[name]}
    report = {'missing': missing, 'changed': changed, 'baseline_symbols': len(expected),
              'kernel_symbols_checked': len(expected.keys() - external),
              'expected_external_module_symbols': sorted(external)}
    (artifacts / 'abi-report.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    require(not missing and not changed, 'Original ROM ABI differs; inspect abi-report.json')
    image = (out / 'arch/arm64/boot/Image').read_bytes()
    require(image[56:60] == b'ARM\x64', 'ARM64 Image format')
    revision = json.loads((artifacts / 'source.json').read_text())['revision']
    release = PINS['adapted_release'] + '-g' + revision[:12]
    require((out / 'include/config/kernel.release').read_text().strip() == release and
            b'Linux version ' + release.encode() + b' ' in image, 'Exact 5.15.194 source revision')
    require((HERE / 'original-signing.der').read_bytes() in image, 'Original module trust certificate missing')
    require(b'ishtar_tether_ttl\0' in image, 'Tethering endpoint not linked')
    for name in ('kernel/module.c', 'security/selinux/ss/services.c'):
        actual_blob = subprocess.check_output(['git', 'hash-object', name], cwd=ROOT, text=True).strip()
        base_blob = PINS['preserved_source_blobs'][name]
        require(actual_blob == base_blob, 'Original module/SELinux implementation differs: ' + name)
    subprocess.run(['llvm-objcopy', '--dump-section=.BTF=' + str(artifacts / 'kernel.btf'),
                    out / 'vmlinux'], check=True)
    btf = (artifacts / 'kernel.btf').read_bytes()
    require(btf[:4] == b'\x9f\xeb\x01\x00' and len(btf) > 24, 'Valid kernel BTF header')
    report.update({'configuration_changes': changes, 'gki_release': release,
                   'original_module_certificate_retained': True, 'module_crc_checks_retained': True,
                   'selinux_implementation_preserved': True, 'thin_lto': True,
                   'kernel_built_on_github': True, 'cpu_limit': 4,
                   'physical_phone_boot_tested': False, 'battery_improvement_measured': False,
                   'physical_tethering_tested': False})
    (artifacts / 'verified.json').write_text(json.dumps(report, sort_keys=True, indent=2) + '\n')
    print('PASS complete original ROM ABI, module trust and kernel image checks', flush=True)


if __name__ == '__main__':
    command, output, destination = sys.argv[1:]
    {'prepare': prepare, 'config': inspect_config, 'verify': verify}[command](
        Path(output).resolve(), Path(destination).resolve())
