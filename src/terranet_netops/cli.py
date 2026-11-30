"""Command line interface; never modifies device or input files."""
import argparse
import csv
import json
from pathlib import Path
import sys
from .audit import audit
from . import __version__


def main(argv=None):
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--version', action='version', version=__version__)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('audit', help='Audit a local text RouterOS export')
    p.add_argument('input', type=Path)
    p.add_argument('--format', choices=['json', 'csv'], default='json')
    p.add_argument('--fail-on-high', action='store_true')
    args = parser.parse_args(argv)
    try:
        if args.input.stat().st_size > 10 * 1024 * 1024:
            parser.error('Input exceeds 10 MiB limit')
        source = args.input.read_text(encoding='utf-8-sig')
        if '\x00' in source:
            parser.error('Binary input unsupported; use a text .rsc export')
    except (OSError, UnicodeError):
        parser.error('Cannot read UTF-8 configuration input')
    report = audit(source)
    if args.format == 'json':
        print(json.dumps(report, indent=2))
    else:
        writer = csv.DictWriter(sys.stdout, fieldnames=['rule', 'severity', 'line', 'message'])
        writer.writeheader()
        writer.writerows(report['findings'])
    return 1 if args.fail_on_high and any(f['severity'] == 'high' for f in report['findings']) else 0


if __name__ == '__main__':
    raise SystemExit(main())
