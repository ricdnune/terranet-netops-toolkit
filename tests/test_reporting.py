import contextlib
import io
import json
from pathlib import Path
import tempfile
import unittest

from terranet_netops.audit import audit
from terranet_netops.cli import main
from terranet_netops.reporting import render_html, render_table, severity_counts


class ReportingTests(unittest.TestCase):
    def setUp(self):
        self.report = audit('/ip firewall filter add chain=input action=accept\n/ip dns set allow-remote-requests=yes')

    def test_counts(self):
        self.assertEqual(severity_counts(self.report), {'high': 1, 'medium': 1, 'low': 0})

    def test_table(self):
        output = render_table(self.report)
        for expected in ('ROS004', 'ROS003', 'HIGH: 1', 'MEDIUM: 1', 'LOW: 0'):
            self.assertIn(expected, output)

    def test_empty_report(self):
        for render in (render_table, render_html):
            self.assertIn('No findings from the implemented checks.', render(audit('')))

    def test_html_is_self_contained(self):
        output = render_html(self.report)
        self.assertIn('<!doctype html>', output)
        self.assertIn('ROS004', output)
        self.assertIn('Content-Security-Policy', output)
        self.assertNotIn('<script', output)
        self.assertNotIn('https://', output)

    def test_html_escapes_fields(self):
        self.report['findings'][0]['message'] = '<script>alert(1)</script>'
        self.assertIn('&lt;script&gt;', render_html(self.report))
        self.assertNotIn('<script>', render_html(self.report))

    def test_no_raw_configuration_values(self):
        report = audit('/ip dns set allow-remote-requests=yes password=SECRET_FIXTURE')
        for render in (render_table, render_html):
            self.assertNotIn('SECRET_FIXTURE', render(report))

    def test_cli_formats_and_exit_codes(self):
        with tempfile.TemporaryDirectory() as folder:
            path = Path(folder) / 'config.rsc'
            path.write_text('/ip firewall filter add chain=input action=accept', encoding='utf-8')
            for fmt, expected in [('json', 'ROS004'), ('csv', 'ROS004'), ('table', 'ROS004'), ('html', '<!doctype html>')]:
                with self.subTest(fmt=fmt), contextlib.redirect_stdout(io.StringIO()) as out:
                    self.assertEqual(main(['audit', str(path), '--format', fmt, '--fail-on-high']), 1)
                    self.assertIn(expected, out.getvalue())
            with contextlib.redirect_stdout(io.StringIO()) as out:
                self.assertEqual(main(['audit', str(path)]), 0)
                self.assertEqual(json.loads(out.getvalue())['schema_version'], 1)


if __name__ == '__main__':
    unittest.main()
