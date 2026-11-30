"""Command line interface; never modifies device or input files."""
import argparse
import csv
import json
from pathlib import Path
import sys
from .audit import audit
from .reporting import render_html, render_table
from .sharing import share_summary
from . import __version__


def main(argv=None):
    parser = argparse.ArgumentParser(description="Terranet NetOps — offline RouterOS configuration review")
    parser.add_argument('--version', action='version', version=__version__)
    sub = parser.add_subparsers(dest='command', required=True)
    p = sub.add_parser('audit', help='Audit a local text RouterOS export')
    p.add_argument('input', type=Path, help='UTF-8 RouterOS text export')
    p.add_argument('--format', choices=['json', 'csv', 'table', 'html'], default='json',
                   help='Report format (default: json)')
    p.add_argument('--fail-on-high', action='store_true',
                   help='Return status 1 if a high-severity finding exists')
    s = sub.add_parser('share-summary', help='Create a minimized JSON audit summary (not a sanitized RSC)')
    s.add_argument('input', type=Path, help='UTF-8 RouterOS text export')
    args = parser.parse_args(argv)
    try:
        if args.input.stat().st_size > 10 * 1024 * 1024:
            parser.error('Input exceeds 10 MiB limit')
        source = args.input.read_text(encoding='utf-8-sig')
        if '\x00' in source:
            parser.error('Binary input unsupported; use a text .rsc export')
    except (OSError, UnicodeError):
        parser.error('Cannot read UTF-8 configuration input')
    if args.command == 'share-summary':
        print(json.dumps(share_summary(source), indent=2))
        return 0
    report = audit(source)
    if args.format == 'json':
        print(json.dumps(report, indent=2))
    elif args.format == 'csv':
        writer = csv.DictWriter(sys.stdout, fieldnames=['rule', 'severity', 'line', 'message'])
        writer.writeheader()
        writer.writerows(report['findings'])
    elif args.format == 'table':
        print(render_table(report))
    else:
        print(render_html(report))
    return 1 if args.fail_on_high and any(f['severity'] == 'high' for f in report['findings']) else 0


if __name__ == '__main__':
    raise SystemExit(main())
