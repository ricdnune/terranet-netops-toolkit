# Terranet NetOps Toolkit

**Practical, offline network operations tools for independent Internet service providers.**

[![CI](https://github.com/ricdnune/terranet-netops-toolkit/actions/workflows/ci.yml/badge.svg)](https://github.com/ricdnune/terranet-netops-toolkit/actions/workflows/ci.yml)
[![License: Apache 2.0](https://img.shields.io/badge/License-Apache%202.0-blue.svg)](LICENSE)
![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB)
![Mode](https://img.shields.io/badge/Mode-Offline%20%2F%20Read--only-0e9488)

[Releases](https://github.com/ricdnune/terranet-netops-toolkit/releases) · [Report a bug](https://github.com/ricdnune/terranet-netops-toolkit/issues) · [Discussions](https://github.com/ricdnune/terranet-netops-toolkit/discussions) · [Español](docs/es.md)

## Why this project?

Small ISPs often manage complex networks with limited engineering resources. Terranet NetOps Toolkit aims to make routine network review more accessible through lightweight, reusable utilities.

The project is inspired by practical ISP operations in Ecuador and earlier backup automation work. It is a new implementation, not an export of private production repositories. External adoption has not yet been established.

## What works today?

| Capability | Status |
| --- | --- |
| RouterOS text export auditing | Available |
| Seven static security checks | Available |
| JSON and CSV reports | Available |
| Human-readable terminal and standalone HTML reports | Available in 0.2.0 |
| Minimized JSON audit summary | Available in 0.2.0 |
| Sanitized, reusable RSC export | Not supported |
| BGP/OSPF validation and structured inventory | Planned |
| Huawei OLT, Zabbix and Proxmox integrations | Planned |

## Quick start

Requires Python 3.10 or later. No third-party runtime dependencies.

```bash
git clone https://github.com/ricdnune/terranet-netops-toolkit.git
cd terranet-netops-toolkit
python -m venv .venv
source .venv/bin/activate
python -m pip install .
terranet-netops audit examples/synthetic.rsc --format table
```

Version 0.2.0 adds table, HTML and minimized summary outputs. Version 0.1.0 supports JSON and CSV.

## Reporting

```bash
terranet-netops audit examples/synthetic.rsc
terranet-netops audit examples/synthetic.rsc --format csv
terranet-netops audit examples/synthetic.rsc --format html > report.html
```

Open the HTML file in your browser. No server, JavaScript, internet connection or external assets are required. The report includes severity totals, finding details, recognized command counts and review limitations.

Use `--fail-on-high` to return exit code 1 when high-severity findings exist. Invalid input returns exit code 2. JSON remains the default format for compatibility with existing scripts.

## Privacy-minimized sharing

```bash
terranet-netops share-summary examples/synthetic.rsc > summary.json
```

The summary contains only fixed rule/severity categories, integer counts, unparsed-command count and a limitations notice. It excludes original configuration strings, file paths, line numbers, IP addresses, names, inventory counts and credentials. It is **not** a redacted RSC file, a backup or a security certificate. Even aggregate counts can disclose security posture; review and obtain authorization before sharing. Do not publish real exports or confidential reports.

## Audit catalog

| Rule | Review item | Severity |
| --- | --- | --- |
| ROS001 | Explicitly enabled plaintext management services | Medium |
| ROS002 | Explicitly unrestricted management address scope | Medium |
| ROS003 | Remote DNS requests enabled | Medium |
| ROS004 | INPUT accept rule without explicit match conditions | High |
| ROS005 | SOCKS proxy enabled | Medium |
| ROS006 | Bandwidth server explicitly enabled without authentication | Medium |
| ROS007 | Strong SSH crypto explicitly disabled | Low |

These are review hints, not proof of exposure or exploitability.

## Security and privacy

The toolkit operates on local text exports. It never connects to devices or modifies input files. Reports omit raw configuration values but can disclose security posture; handle them appropriately. Keep real exports outside this repository. Binary backups are unsupported. The toolkit does not sanitize original exports; use the minimized summary when an aggregate is sufficient.

This is not a complete RouterOS interpreter or an effective firewall evaluator. It does not resolve defaults, selectors, scripts, rule ordering, reachability or live state. A clean report is not a security certification. Unparsed commands are counted in JSON, table and HTML. Command counts are not live inventory totals.

## Development

```bash
python -m unittest discover -s tests -v
```

CI runs installation, tests and CLI smoke checks on Python 3.10–3.13. All examples use synthetic data.

## Contribute

Network operators and developers are welcome to share feedback, propose rules or submit reproducible bug reports with synthetic fixtures. See [CONTRIBUTING.md](CONTRIBUTING.md), [SECURITY.md](SECURITY.md) and [CHANGELOG.md](CHANGELOG.md).

Licensed under [Apache 2.0](LICENSE).
