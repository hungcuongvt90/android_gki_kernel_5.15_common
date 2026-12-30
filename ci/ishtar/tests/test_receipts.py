"""Regression checks for evidence accepted by the kernel compatibility gates."""
import importlib.util
from pathlib import Path
import tempfile
import unittest

HERE = Path(__file__).resolve().parent.parent


def module(name):
    spec = importlib.util.spec_from_file_location('ishtar_' + name, HERE / (name + '.py'))
    result = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(result)
    return result


emulate = module('emulate')
verify = module('verify')


class EvidenceChecks(unittest.TestCase):
    def transcript(self):
        return ('ISHTAR EMULATED BOOT\nY\nLZ4_STATUS=0\nNETCHECK_STATUS=0\n'
                'PASS ISHTAR LZ4 24 kernel round trips\n'
                'PASS COMPLETE EMULATED KERNEL BOOT AND FORWARDING\n'
                + '\n'.join(emulate.expected_results()) + '\n')

    def test_all_expected_packets_are_distinct(self):
        self.assertEqual(len(set(emulate.expected_results())), 28)

    def test_complete_transcript_is_accepted(self):
        emulate.verify_text(self.transcript())

    def test_incomplete_packet_transcript_is_rejected(self):
        for marker in emulate.expected_results():
            with self.subTest(marker=marker), self.assertRaises(ValueError):
                emulate.verify_text(self.transcript().replace(marker, ''))

    def test_failed_lz4_test_is_rejected(self):
        with self.assertRaises(ValueError):
            emulate.verify_text(self.transcript().replace('LZ4_STATUS=0', 'LZ4_STATUS=1'))

    def test_packet_failure_is_reported_before_missing_success_marker(self):
        with self.assertRaisesRegex(ValueError, 'BPF selected IPv4.*observed=63'):
            emulate.verify_text('FAIL BPF selected IPv4 input=64 expected=64 observed=63\r\nNETCHECK_STATUS=1\r\n')

    def test_kernel_exceptions_are_rejected(self):
        for failure in ('Oops:', 'BUG:', 'CFI failure', 'Kernel panic', 'FAIL ISHTAR LZ4'):
            with self.subTest(failure=failure), self.assertRaises(ValueError):
                emulate.verify_text(self.transcript() + failure)

    def test_original_pinned_inputs_match(self):
        names = set(verify.inputs())
        self.assertEqual(len(names), 8585)
        self.assertEqual(len(names - set(verify.PINS['external_abi_symbols'])), 8575)

    def test_unreviewed_config_change_is_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            root = Path(directory)
            text = (HERE / 'base.config').read_text()
            (root / '.config').write_text(text.replace('CONFIG_CFI_CLANG=y', '# CONFIG_CFI_CLANG is not set'))
            with self.assertRaisesRegex(ValueError, 'Unreviewed config'):
                verify.inspect_config(root, root)

    def test_config_parser_retains_disabled_and_string_values(self):
        self.assertEqual(verify.configuration('CONFIG_A="a b"\n# CONFIG_B is not set\n'),
                         {'CONFIG_A': '"a b"', 'CONFIG_B': 'n'})


if __name__ == '__main__':
    unittest.main()
