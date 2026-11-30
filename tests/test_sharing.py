import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest
from unittest.mock import patch

from terranet_netops.cli import main
from terranet_netops.sharing import RULES, LEVELS, share_summary


class ShareSummaryTests(unittest.TestCase):
    def test_fixed_schema_and_counts(self):
        result = share_summary('/ip dns set allow-remote-requests=yes\n/ip firewall filter add chain=input action=accept')
        self.assertEqual(set(result), {'schema_version', 'mode', 'finding_counts',
                                      'severity_counts', 'total_findings',
                                      'unparsed_commands', 'limitations'})
        self.assertEqual(set(result['finding_counts']), set(RULES))
        self.assertEqual(set(result['severity_counts']), set(LEVELS))
        self.assertEqual(result['finding_counts']['ROS003'], 1)
        self.assertEqual(result['finding_counts']['ROS004'], 1)
        self.assertEqual(result['total_findings'], 2)
        self.assertEqual(sum(result['severity_counts'].values()), 2)

    def test_no_raw_values_or_topology(self):
        source = (
            '# PRIVATE_COMMENT\n'
            '/ip address add address=192.0.2.33/24 interface=PRIVATE_INTERFACE\n'
            '/ip dns set allow-remote-requests=yes password=PRIVATE_PASSWORD\n'
            '/system identity set name=PRIVATE_HOST\n'
            '/user add name=PRIVATE_USER password=PRIVATE_SECRET\n'
            '/ip firewall filter add chain=input action=accept comment="PRIVATE_NOTE"\n'
            '/private-section add value=PRIVATE_UNKNOWN'
        )
        output = json.dumps(share_summary(source))
        for secret in ('PRIVATE_', '192.0.2.33', 'private-section', 'command_counts',
                       'interface', 'message', '"line"'):
            self.assertNotIn(secret, output)

    def test_empty_summary(self):
        result = share_summary('')
        self.assertEqual(result['total_findings'], 0)
        self.assertTrue(all(value == 0 for value in result['finding_counts'].values()))
        self.assertIn('not a sanitized configuration', result['limitations'])

    def test_unparsed_counts_only(self):
        result = share_summary('/ip dns set comment="PRIVATE_BROKEN')
        self.assertEqual(result['unparsed_commands'], 1)
        self.assertNotIn('PRIVATE_BROKEN', json.dumps(result))

    def test_unrecognized_report_fields_dropped(self):
        report = {'findings': [{'rule': 'PRIVATE_RULE', 'severity': 'high'},
                               {'rule': 'ROS001', 'severity': 'PRIVATE_LEVEL'}],
                  'unparsed_commands': 0, 'command_counts': {'PRIVATE_SECTION': 99}}
        with patch('terranet_netops.sharing.audit', return_value=report):
            result = share_summary('')
        self.assertEqual(result['total_findings'], 0)
        self.assertNotIn('PRIVATE_', json.dumps(result))

    def test_cli_preserves_input_and_omits_filename(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'PRIVATE_FILENAME.rsc'
            source = '/ip dns set allow-remote-requests=yes'
            path.write_text(source, encoding='utf-8')
            with contextlib.redirect_stdout(io.StringIO()) as stdout:
                self.assertEqual(main(['share-summary', str(path)]), 0)
            self.assertEqual(json.loads(stdout.getvalue())['total_findings'], 1)
            self.assertNotIn('PRIVATE_FILENAME', stdout.getvalue())
            self.assertEqual(path.read_text(encoding='utf-8'), source)

    def test_binary_input_rejected(self):
        with tempfile.TemporaryDirectory() as directory:
            path = Path(directory) / 'backup.rsc'
            path.write_bytes(b'\x00\x01')
            with contextlib.redirect_stderr(io.StringIO()), self.assertRaises(SystemExit) as error:
                main(['share-summary', str(path)])
            self.assertEqual(error.exception.code, 2)


if __name__ == '__main__':
    unittest.main()
