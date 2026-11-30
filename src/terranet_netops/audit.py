"""Conservative static checks for common RouterOS export commands.

No device connections, no raw configuration in reports. Not a full RouterOS parser.
"""
from dataclasses import dataclass, asdict
import re
import shlex


@dataclass(frozen=True)
class Finding:
    rule: str
    severity: str
    line: int
    message: str


def commands(source: str):
    """Yield starting line, normalized section, verb and simple key/value fields."""
    section = ""
    pending = ""
    start = 1
    for number, line in enumerate(source.splitlines(), 1):
        if not pending:
            start = number
        stripped = line.strip()
        if not pending and (not stripped or stripped.startswith('#')):
            continue
        if stripped.endswith('\\') and not stripped.endswith('\\\\'):
            pending += stripped[:-1] + ' '
            continue
        raw = pending + stripped
        pending = ""
        try:
            words = shlex.split(raw, comments=False, posix=True)
        except ValueError:
            yield start, "", "unparsed", {}
            continue
        if not words:
            continue
        verbs = {'add', 'set', 'enable', 'disable', 'remove'}
        if words[0].startswith('/'):
            split = next((i for i, w in enumerate(words) if w in verbs), len(words))
            section = ' '.join(words[:split]).replace('/', ' ').strip()
            words = words[split:]
        if not words:
            continue
        if words[0] not in verbs:
            yield start, "", "unparsed", {}
            continue
        attrs = dict(w.split('=', 1) for w in words[1:] if '=' in w and not w.startswith('='))
        if len(words) > 1 and '=' not in words[1] and not words[1].startswith('['):
            attrs['_target'] = words[1]
        yield start, section, words[0], attrs
    if pending:
        yield start, "", "unparsed", {}


def audit(source: str) -> dict:
    findings = []
    counts = {}
    skipped = 0
    for line, section, verb, attrs in commands(source):
        if verb == 'unparsed':
            skipped += 1
            continue
        # Only fixed categories; arbitrary input section names never enter reports.
        if section in {'interface ethernet', 'interface bridge', 'interface vlan', 'ip address', 'ip service', 'ip firewall filter', 'routing bgp connection', 'routing ospf interface-template'}:
            counts[section] = counts.get(section, 0) + 1
        def add(rule, severity, message):
            findings.append(Finding(rule, severity, line, message))
        if attrs.get('disabled') == 'yes' or verb in {'disable', 'remove'}:
            continue
        if section == 'ip service' and verb in {'set', 'add', 'enable'}:
            target = attrs.get('_target', attrs.get('name', '')).lower()
            if target in {'ftp', 'telnet', 'www', 'api'} and (attrs.get('disabled') == 'no' or verb in {'add', 'enable'}):
                add('ROS001', 'medium', 'Explicitly enabled plaintext management service; review need and access restrictions.')
            if target in {'ssh', 'winbox', 'api-ssl', 'www-ssl'} and attrs.get('address') in {'0.0.0.0/0', '::/0'}:
                add('ROS002', 'medium', 'Management service has an unrestricted address scope; review firewall policy.')
        if section == 'ip dns' and attrs.get('allow-remote-requests') == 'yes':
            add('ROS003', 'medium', 'Remote DNS requests enabled; verify access is restricted to intended clients.')
        if section == 'ip firewall filter' and verb == 'add' and attrs.get('chain') == 'input' and attrs.get('action') == 'accept':
            selectors = set(attrs) - {'chain', 'action', 'comment', 'disabled', 'log', 'log-prefix', 'place-before'}
            if not selectors:
                add('ROS004', 'high', 'Input accept rule has no explicit match conditions; inspect ordering and exposure.')
        if section == 'ip socks' and attrs.get('enabled') == 'yes':
            add('ROS005', 'medium', 'SOCKS proxy enabled; verify authorization and access policy.')
        if section == 'tool bandwidth-server' and attrs.get('authenticate') == 'no' and attrs.get('enabled') == 'yes':
            add('ROS006', 'medium', 'Bandwidth server explicitly enabled without authentication.')
        if section == 'ip ssh' and attrs.get('strong-crypto') == 'no':
            add('ROS007', 'low', 'Strong SSH crypto explicitly disabled; review supported settings.')
    return {'schema_version': 1, 'mode': 'offline-static', 'findings': [asdict(f) for f in findings], 'command_counts': counts, 'unparsed_commands': skipped, 'limitations': 'Heuristic checks only; no effective firewall evaluation or device state verification.'}
