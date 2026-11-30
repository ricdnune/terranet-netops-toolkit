# Terranet NetOps Toolkit

Small, offline network operations tools for independent internet service providers.

The initial release focuses on reviewing RouterOS text configuration exports without connecting to a router. It is inspired by practical ISP operations and earlier backup automation work; it is a new implementation, not an export of private production repositories.

## Features in 0.1.0

- Seven static configuration checks: management services, address scope, DNS, broad input accept rules, SOCKS, bandwidth server authentication and SSH crypto.
- JSON and CSV reports with fixed rule messages and source line numbers; no raw configuration values in report output.
- Counts of recognized configuration commands (not a live device inventory).
- Offline operation with no third-party runtime dependencies.
- Synthetic example and automated tests.

## Quick start

Requires Python 3.10 or later.

```sh
python -m venv .venv
source .venv/bin/activate
python -m pip install .
terranet-netops audit examples/synthetic.rsc
terranet-netops audit examples/synthetic.rsc --format csv
python -m unittest discover -s tests -v
```

To inspect your own export, keep it outside the repository. Use `--fail-on-high` to return status 1 when a high-severity heuristic finding is present.

## Security and limitations

This is a preliminary heuristic audit, not a RouterOS interpreter or effective firewall evaluator. It does not resolve defaults, selectors, scripts, rule ordering, reachability or live state. Findings require manual review; no findings does not mean a device is secure. Unparsed commands are counted in JSON. CSV contains findings only. Binary backups are not supported. Reports avoid raw input values but may still disclose security posture and should be handled accordingly. Never commit real exports or credentials. The toolkit does not redact or make original RSC files safe to publish.

## Roadmap

Improve parser coverage and tests, build a safe export redaction workflow, add structured inventory, and explore read-only integrations for Huawei OLT, Zabbix and Proxmox. These features are planned, not available today.

## Community

Feedback and reproducible issues using synthetic data are welcome. See [CONTRIBUTING](CONTRIBUTING.md), [SECURITY](SECURITY.md) and [Spanish guide](docs/es.md).

License: Apache-2.0.
