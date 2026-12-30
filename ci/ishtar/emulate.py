"""Require a real emulated boot and all native/BPF packet and LZ4 results."""
import hashlib
import json
from pathlib import Path
import sys


def expected_results():
    expected = []
    for version in (4, 6):
        for name, initial, final in (('normal inactive', 64, 63), ('normal selected', 64, 64),
                                    ('normal lower boundary', 2, 2), ('normal return', 64, 63),
                                    ('local origin', 64, 64), ('expired packet', 1, -1),
                                    ('maximum hop', 255, 255), ('BPF inactive', 64, 63),
                                    ('BPF selected', 64, 64), ('BPF lower boundary', 2, 2),
                                    ('BPF maximum', 255, 255), ('BPF expired', 1, -1)):
            expected.append(f'PASS {name} IPv{version} input={initial} output={final}')
    for name, final in (('invalid updates preserve selection', 64), ('unselected downstream', 63),
                        ('unselected upstream', 63), ('device down invalidates selection', 63)):
        expected.append(f'PASS {name} IPv4 input=64 output={final}')
    return expected


def verify_text(text):
    text = text.replace('\r\n', '\n')
    for line in text.splitlines():
        if any(marker in line for marker in ('FAIL ', 'Kernel panic', 'Oops:', 'BUG:', 'CFI failure')):
            raise ValueError('Guest reported: ' + line)
    required = ['ISHTAR EMULATED BOOT\nY\n', 'LZ4_STATUS=0', 'NETCHECK_STATUS=0',
                'PASS ISHTAR LZ4 24 kernel round trips', 'PASS COMPLETE EMULATED KERNEL BOOT AND FORWARDING']
    for marker in required:
        if marker not in text:
            raise ValueError('Missing successful QEMU result: ' + marker)
    for line in expected_results():
        if line not in text.splitlines():
            raise ValueError('Missing packet result: ' + line)


if __name__ == '__main__':
    artifacts = Path(sys.argv[1])
    log = artifacts / 'qemu.log'
    verify_text(log.read_text())
    receipt = {'emulated_boot_passed': True, 'packet_cases': len(expected_results()),
               'lz4_round_trips': 24, 'native_power_efficient_workqueues': True,
               'qemu_log_sha256': hashlib.sha256(log.read_bytes()).hexdigest(),
               'physical_phone_boot_tested': False, 'physical_tethering_tested': False,
               'battery_improvement_measured': False}
    (artifacts / 'emulated-verified.json').write_text(json.dumps(receipt, sort_keys=True, indent=2) + '\n')
    print('PASS emulated boot, native workqueues, all 28 packet cases and 24 LZ4 round trips')
