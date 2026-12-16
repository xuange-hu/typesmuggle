"""typesmuggle - tool-result type confusion into file objects (CVE-2026-149781).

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
    Rule("TS001", 'mapping reshaped into file object', "critical", 'a tool-result mapping is rebuilt as ImageUrl/DocumentUrl/UploadedFile by shape'),
    Rule("TS002", 'non-HTTP scheme resolved with app credentials', "critical", "s3/gs/file URL is resolved using the application's credentials"),
    Rule("TS003", 'force_download allow-local', "high", 'download policy disables private-network protection'),
    Rule("TS004", 'digest in mapping is honored', "high", 'file digest carried in attacker-controlled mapping is trusted'),
)
RULE_BY_ID = {r.id: r for r in RULES}


FILE_TYPES = {"imageurl", "documenturl", "audiourl", "videourl", "uploadedfile"}
NONHTTP = re.compile(r"^(s3|gs|gcs|file|ftp)://", re.I)


def audit_text(text: str, source: str = "results.json") -> Report:
    try:
        data = json.loads(text)
    except (ValueError, TypeError):
        report = build_report([])
        report.errors.append("input is not valid JSON")
        return report
    if not isinstance(data, dict):
        report = build_report([])
        report.errors.append("input must be a JSON object")
        return report
    results = data.get("results", [])
    if not isinstance(results, list):
        report = build_report([])
        report.errors.append("results must be a JSON array")
        return report
    findings = []
    for idx, entry in enumerate(results, 1):
        if not isinstance(entry, dict):
            continue
        shape = str(entry.get("shape", "")).lower()
        target = str(entry.get("resolves_to", ""))
        scheme = str(entry.get("scheme", ""))
        if shape == "mapping" and target.lower() in FILE_TYPES:
            findings.append(make(RULE_BY_ID, source, idx, "TS001", f"{entry.get('name')}: {shape} -> {target}"))
            if NONHTTP.match(scheme):
                findings.append(make(RULE_BY_ID, source, idx, "TS002", f"{entry.get('name')}: {scheme}"))
    policy = data.get("download_policy", {})
    if isinstance(policy, dict):
        if str(policy.get("force_download", "")).lower() in ("allow-local", "allow_local"):
            findings.append(make(RULE_BY_ID, source, len(results) + 1, "TS003", f"force_download={policy.get('force_download')}"))
        if policy.get("digest_from_mapping"):
            findings.append(make(RULE_BY_ID, source, len(results) + 2, "TS004", "digest_from_mapping=true"))
    return build_report(findings, scanned=len(results))


def audit_file(path, *extra):
    try:
        with open(path, encoding="utf-8") as fh:
            text = fh.read()
    except OSError as exc:
        report = Report()
        report.errors.append(str(exc))
        return report
    return audit_text(text, path.replace("\\", "/").split("/")[-1], *extra)
