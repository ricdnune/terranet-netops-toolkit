import json
import unittest
from terranet_netops.audit import audit


class AuditTests(unittest.TestCase):
    def rules(self, text):
        return [f['rule'] for f in audit(text)['findings']]

    def test_plaintext_enabled(self):
        self.assertEqual(self.rules('/ip service\nset telnet disabled=no'), ['ROS001'])

    def test_plaintext_disabled(self):
        self.assertEqual(self.rules('/ip service\nset ftp disabled=yes'), [])

    def test_unrestricted(self):
        self.assertEqual(self.rules('/ip service set ssh address=::/0'), ['ROS002'])

    def test_dns(self):
        self.assertEqual(self.rules('/ip dns set allow-remote-requests=yes'), ['ROS003'])

    def test_broad_input(self):
        self.assertEqual(self.rules('/ip firewall filter add chain=input action=accept'), ['ROS004'])

    def test_constrained_input(self):
        self.assertEqual(self.rules('/ip firewall filter add chain=input action=accept protocol=icmp'), [])

    def test_socks(self):
        self.assertEqual(self.rules('/ip socks set enabled=yes'), ['ROS005'])

    def test_bandwidth(self):
        self.assertEqual(self.rules('/tool bandwidth-server set enabled=yes authenticate=no'), ['ROS006'])

    def test_ssh(self):
        self.assertEqual(self.rules('/ip ssh set strong-crypto=no'), ['ROS007'])

    def test_continuation(self):
        r = audit('/ip firewall filter\nadd chain=input \\\n action=accept')
        self.assertEqual(r['findings'][0]['line'], 2)

    def test_malformed(self):
        self.assertEqual(audit('/ip dns set comment="broken')['unparsed_commands'], 1)

    def test_no_raw_data(self):
        r = json.dumps(audit('/ip address add address=192.0.2.7/24 comment="example secret"\n/ip dns set allow-remote-requests=yes password=secret'))
        self.assertNotIn('192.0.2.7', r)
        self.assertNotIn('secret', r)

    def test_unknown_section_not_reported(self):
        self.assertNotIn('private-name', json.dumps(audit('/private-name add value=abc')))

    def test_disabled_filter(self):
        self.assertEqual(self.rules('/ip firewall filter add chain=input action=accept disabled=yes'), [])

    def test_counts_are_commands_not_devices(self):
        self.assertEqual(audit('/ip address add address=192.0.2.1/24')['command_counts'], {'ip address': 1})


if __name__ == '__main__':
    unittest.main()
