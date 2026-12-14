"""sandboxdrift - sandbox protection-mechanism failure detector.

Zero dependency. Distinct detector; shared evidence-first report core.
Every finding carries source, line, rule id and a truncated raw evidence line.
"""
from __future__ import annotations

import json
import re
from pathlib import Path

from ._core import (SEVERITIES, SEV_ORDER, Finding, Report, Rule, build_report,
                    make, passes, render_json, render_text)

RULES: tuple[Rule, ...] = (
    Rule("SD001", 'eval enabled inside sandbox', "critical", 'sandbox permits eval/Function on untrusted code'),
    Rule("SD002", 'host bridge exposed', "high", 'a host bridge or native binding is reachable from sandbox'),
    Rule("SD003", 'deny-policy has bypass', "high", 'command deny policy can be disabled by env/config'),
    Rule("SD004", 'protection declared but disabled', "medium", 'isolation flag advertised but set to false'),
)
RULE_BY_ID = {r.id: r for r in RULES}


DANGEROUS = {"eval", "function", "require", "process", "native", "child_process"}


def audit_text(text: str, source: str = "sandbox.json") -> Report:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    if not isinstance(data, dict):
        report = build_report([])
        report.errors.append("sandbox declaration must be a JSON object")
        return report
    caps = data.get("caps", [])
    if not isinstance(caps, list):
        caps = []
    findings = []
    bad = [str(c) for c in caps if str(c).lower() in DANGEROUS]
    if bad:
        findings.append(make(RULE_BY_ID, source, 1, "SD001", f"caps={bad}"))
    if data.get("host_bridge"):
        findings.append(make(RULE_BY_ID, source, 1, "SD002", "host_bridge=true"))
    policy = data.get("deny_policy", {})
    if isinstance(policy, dict) and policy.get("bypass_env"):
        findings.append(make(RULE_BY_ID, source, 1, "SD003", f"bypass_env={policy.get('bypass_env')}"))
    if data.get("advertised_isolation") and not data.get("isolation"):
        findings.append(make(RULE_BY_ID, source, 1, "SD004", "advertised_isolation=true isolation=false"))
    return build_report(findings, scanned=len(caps) + 3)


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
