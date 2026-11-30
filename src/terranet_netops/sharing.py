"""Minimized audit summaries; never a sanitized or restorable RSC export."""
from collections import Counter
from .audit import audit

RULES = ("ROS001", "ROS002", "ROS003", "ROS004", "ROS005", "ROS006", "ROS007")
LEVELS = ("high", "medium", "low")


def share_summary(source: str) -> dict:
    """Project audit findings onto fixed categories and integer counts.

    No input strings, file paths, line numbers, inventory, identifiers, hashes,
    configuration commands or comments are included. Counts can still reveal
    security posture; review and authorize disclosure.
    """
    report = audit(source)
    rules = Counter()
    levels = Counter()
    for finding in report["findings"]:
        if finding["rule"] in RULES and finding["severity"] in LEVELS:
            rules[finding["rule"]] += 1
            levels[finding["severity"]] += 1
    return {
        "schema_version": 1,
        "mode": "minimized-audit-summary",
        "finding_counts": {rule: rules[rule] for rule in RULES},
        "severity_counts": {level: levels[level] for level in LEVELS},
        "total_findings": sum(rules.values()),
        "unparsed_commands": report["unparsed_commands"],
        "limitations": (
            "Heuristic aggregate only; not a sanitized configuration or proof of security. "
            "Counts may disclose security posture. Review before sharing."
        ),
    }
