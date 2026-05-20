"""
Report Node v5
Tasks implemented:
  8. Confidence breakdown with itemized score table
  - Dashboard summary at top
  - Critical DB error evidence prominently shown
  - JSON export alongside markdown
  - FALSE_POSITIVE findings excluded from main report
"""

import logging
import os
import json
from datetime import datetime
from urllib.parse import urlparse

logger = logging.getLogger(__name__)
REPORTS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "reports")
ARTIFACTS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "artifacts")

# ── Task 8: Confidence breakdown label map ────────────────────────────────────
BREAKDOWN_LABELS = {
    "sqlmap_signal": "sqlmap signal",
    "critical_db_error": "critical DB error",
    "error_validation": "error-based validation",
    "boolean_validation": "boolean validation",
    "time_validation": "time-based validation",
    "response_diff": "response diff",
    "repeatability": "repeatability",
    "deep_scan_bonus": "deep scan bonus",
}


def _format_breakdown(breakdown: dict) -> str:
    """
    Task 8: Itemized confidence score table with running total.

    Example output:
      | Component              | Score |
      |------------------------|-------|
      | sqlmap signal          | +40   |
      | critical DB error      | +40   |
      | repeatability          | +5    |
      | **Final**              | **85**|
    """
    if not breakdown:
        return "  No breakdown available."

    total = sum(breakdown.values())
    lines = ["| Component | Score |", "|-----------|-------|"]
    for key, pts in sorted(breakdown.items(), key=lambda x: -x[1]):
        label = BREAKDOWN_LABELS.get(key, key.replace("_", " "))
        lines.append(f"| {label} | +{pts} |")
    lines.append(f"| **Final Confidence** | **{min(total, 100)}%** |")
    return "\n".join(f"  {l}" for l in lines)


def _format_evidence(evidence: dict) -> str:
    lines = []

    # ── Critical DB error — highest priority ──
    crit = evidence.get("critical_db_error", {})
    if crit:
        lines.append("  **⚠ Critical DB Error Evidence:**")
        lines.append(f"  - Payload: `{crit.get('payload', 'N/A')}`")
        lines.append(f"  - Observed: `{crit.get('error_snippet', 'N/A')}`")
        lines.append("  - Verdict: Database returned a raw error — input reached SQL parser.")
        lines.append("")

    # Error evidence
    for er in evidence.get("error", {}).get("results", []):
        if er.get("error_page_triggered") or er.get("response_type_changed") or er.get("score", 0) > 0:
            lines.append("  **Error-based Evidence:**")
            lines.append(f"  - Payload: `{er.get('payload', 'N/A')}`")
            lines.append(f"  - Response status: {er.get('status', '?')} (baseline: {er.get('baseline_status', '?')})")
            lines.append(f"  - Response length: {er.get('length', '?')}B (baseline: {er.get('baseline_length', '?')}B)")
            if er.get("error_snippet"):
                snippet = er["error_snippet"][:150].replace("\n", " ")
                lines.append(f"  - Error snippet: `{snippet}`")
            if er.get("response_type_changed"):
                lines.append("  - Response type changed: JSON → HTML error page")
            lines.append("")
            break

    # Boolean evidence
    best = max(evidence.get("boolean", {}).get("results", []), key=lambda x: x.get("score", 0), default=None)
    if best and best.get("score", 0) > 0:
        lines.append("  **Boolean Test Evidence:**")
        lines.append(f"  - True payload: `{best.get('true_payload', 'N/A')}`")
        lines.append(f"  - False payload: `{best.get('false_payload', 'N/A')}`")
        lines.append(f"  - True: {best.get('true_status', '?')} status, {best.get('true_length', '?')}B")
        lines.append(f"  - False: {best.get('false_status', '?')} status, {best.get('false_length', '?')}B")
        lines.append(f"  - Baseline: {best.get('baseline_length', '?')}B ({best.get('baseline_items', '?')} items)")
        if "true_items" in best:
            lines.append(f"  - JSON items: true={best['true_items']}, false={best.get('false_items', '?')}")
        if best.get("query_disruption"):
            lines.append("  - ⚠ Query disruption: injection broke the query (all results returned 0 items)")
        lines.append("")

    # Time evidence
    for tr in evidence.get("time", {}).get("results", []):
        if tr.get("passed"):
            lines.append("  **Time-based Evidence:**")
            lines.append(f"  - Payload: `{tr.get('payload', 'N/A')}`")
            lines.append(f"  - Baseline: {tr.get('baseline_time', '?')}s")
            lines.append(f"  - Injected: {tr.get('response_time', '?')}s (delay: {tr.get('delay', '?')}s)")
            lines.append("")
            break

    # Response diff evidence
    for rd in evidence.get("response_diff", {}).get("results", []):
        if rd.get("status_changed") or rd.get("major_length_change") or rd.get("type_changed"):
            lines.append("  **Response Diff Evidence:**")
            lines.append(f"  - Payload: `{rd.get('payload', 'N/A')}`")
            lines.append(f"  - Normal: {rd.get('normal_status', '?')} status, {rd.get('normal_length', '?')}B")
            lines.append(f"  - Injected: {rd.get('inject_status', '?')} status, {rd.get('inject_length', '?')}B")
            lines.append("")
            break

    # Deep scan evidence
    deep = evidence.get("deep_scan", {})
    if deep:
        for br in deep.get("aggressive_boolean", []):
            if br.get("json_diff") or br.get("length_diff") or br.get("status_diff"):
                lines.append("  **Deep Scan Evidence:**")
                lines.append(f"  - True: `{br.get('true', 'N/A')}`")
                lines.append(f"  - False: `{br.get('false', 'N/A')}`")
                if "true_items" in br:
                    lines.append(f"  - JSON items: true={br['true_items']}, false={br.get('false_items', '?')}")
                lines.append("")
                break

    return "\n".join(lines) if lines else "  No detailed evidence captured.\n"


def generate_report(state):
    findings = state.get("findings", [])
    target_url = state.get("target_url", "unknown")
    ts = datetime.now().strftime("%Y-%m-%d_%H-%M-%S")
    date = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

    # Exclude FALSE_POSITIVEs from report display
    reportable = [f for f in findings if f.get("status") != "FALSE_POSITIVE"]
    confirmed = [f for f in reportable if f["status"] == "CONFIRMED"]
    likely = [f for f in reportable if f["status"] == "LIKELY"]
    possible = [f for f in reportable if f["status"] == "POSSIBLE"]
    false_positives = [f for f in findings if f.get("status") == "FALSE_POSITIVE"]

    # ── Dashboard ──
    lines = [
        "# SQL Injection Vulnerability Report", "",
        "## Dashboard", "",
        "```",
        f"Target:              {target_url}",
        f"Date:                {date}",
        f"Auth Method:         {state.get('auth_method', 'N/A')}",
        "",
        "Discovery:",
        f"  Endpoints found:   {len(state.get('discovered_urls', []))}",
        f"  Candidates:        {len(state.get('candidate_endpoints', []))}",
        "",
        "Results:",
        f"  CONFIRMED:         {len(confirmed)}",
        f"  LIKELY:            {len(likely)}",
        f"  POSSIBLE:          {len(possible)}",
        f"  FALSE_POSITIVE:    {len(false_positives)} (suppressed)",
        "",
        "Tools:",
    ]

    from tools.katana_runner import is_katana_installed
    from tools.arjun_runner import is_arjun_installed
    import shutil

    tool_rows = [
        ("Playwright", True),
        ("sqlmap", shutil.which("sqlmap") is not None),
        ("Katana", is_katana_installed()),
        ("Arjun", is_arjun_installed()),
    ]
    try:
        import requests as _req
        r = _req.get("http://localhost:11434/api/tags", timeout=2)
        ollama_ok = r.status_code == 200
    except Exception:
        ollama_ok = False
    tool_rows.append(("Ollama", ollama_ok))

    for name, ok in tool_rows:
        icon = "✓" if ok else "✗"
        status = "OK" if ok else "not installed"
        lines.append(f"  {icon} {name:<12} {status}")

    lines.extend(["```", "", "---", ""])

    # ── Findings ──
    num = 0
    for category, label in [(confirmed, "CONFIRMED"), (likely, "LIKELY"), (possible, "POSSIBLE")]:
        for f in category:
            num += 1
            status_icon = {"CONFIRMED": "🔴", "LIKELY": "🟠", "POSSIBLE": "🟡"}.get(label, "")
            lines.extend([
                f"## Finding {num} — {status_icon} {label}", "",
                f"- **Endpoint:** `{f['endpoint']}`",
                f"- **Parameter:** `{f['parameter']}`",
                f"- **Type:** {f['injection_type']}",
                f"- **Confidence:** {f.get('confidence', 'N/A')}%",
                f"- **Severity:** {f['risk']}",
                f"- **Validation Results:**",
                f"  - Boolean:       {'✓ PASS' if f.get('boolean_validated') else '✗ FAIL'}",
                f"  - Time-based:    {'✓ PASS' if f.get('time_validated') else '✗ FAIL'}",
                f"  - Error-based:   {'✓ PASS' if f.get('error_validated') else '✗ FAIL'}",
                f"  - Response Diff: {'✓ PASS' if f.get('diff_validated') else '✗ FAIL'}",
                f"  - Reproducible:  {'✓ YES' if f.get('repeatable', True) else '✗ NO'}",
                f"  - Quorum:        {f.get('valid_count', '?')}/4 validations passed",
            ])

            if f.get("critical_error"):
                lines.append("- **⚠ Critical DB Error:** YES — database returned raw error message")

            if f.get("explanation"):
                lines.append(f"- **Analysis:** {f['explanation']}")

            fix = f.get("fix_suggestion") or f"Use parameterized queries for `{f['parameter']}`. Disable verbose DB error messages in production."
            lines.append(f"- **Recommendation:** {fix}")

            lines.append("")

            # ── Task 8: Confidence Breakdown Table ──
            breakdown = f.get("confidence_breakdown", {})
            if breakdown:
                lines.append("### Confidence Breakdown")
                lines.append("")
                lines.append(_format_breakdown(breakdown))
                lines.append("")

            # Evidence
            evidence = f.get("evidence", {})
            if evidence:
                lines.append("### Evidence")
                lines.append("")
                lines.append(_format_evidence(evidence))

            lines.extend(["---", ""])

    if not confirmed and not likely and not possible:
        lines.extend([
            "## No Reportable Vulnerabilities Found", "",
            "No SQL injection vulnerabilities with sufficient evidence were confirmed.",
            "",
            f"> {len(false_positives)} finding(s) were classified as FALSE_POSITIVE due to insufficient evidence or validation quorum.", "",
        ])

    errors = state.get("errors", [])
    if errors:
        lines.extend(["## Scan Errors", ""] + [f"- {e}" for e in errors] + [""])

    # ── Write files ──
    os.makedirs(REPORTS_DIR, exist_ok=True)
    os.makedirs(ARTIFACTS_DIR, exist_ok=True)

    name = urlparse(target_url).netloc.replace(":", "_").replace(".", "_")

    md_path = os.path.join(REPORTS_DIR, f"report_{name}_{ts}.md")
    with open(md_path, "w") as fh:
        fh.write("\n".join(lines))
    logger.info(f"[REPORT] Markdown: {md_path}")

    json_data = {
        "target": target_url,
        "date": date,
        "auth_method": state.get("auth_method"),
        "endpoints_discovered": len(state.get("discovered_urls", [])),
        "candidates_scanned": len(state.get("candidate_endpoints", [])),
        "summary": {
            "confirmed": len(confirmed),
            "likely": len(likely),
            "possible": len(possible),
            "false_positive": len(false_positives),
        },
        "findings": [
            {
                "endpoint": f["endpoint"],
                "parameter": f["parameter"],
                "injection_type": f["injection_type"],
                "confidence": f.get("confidence"),
                "confidence_breakdown": f.get("confidence_breakdown", {}),
                "status": f["status"],
                "severity": f["risk"],
                "critical_error": f.get("critical_error", False),
                "boolean_validated": f.get("boolean_validated"),
                "time_validated": f.get("time_validated"),
                "error_validated": f.get("error_validated"),
                "diff_validated": f.get("diff_validated"),
                "repeatable": f.get("repeatable", True),
                "valid_count": f.get("valid_count", 0),
                "explanation": f.get("explanation", ""),
                "fix_suggestion": f.get("fix_suggestion", ""),
            }
            for f in findings
        ],
    }

    json_path = os.path.join(ARTIFACTS_DIR, f"findings_{name}_{ts}.json")
    with open(json_path, "w") as fh:
        json.dump(json_data, fh, indent=2)
    logger.info(f"[REPORT] JSON: {json_path}")

    return {"report_path": md_path, "current_step": "done"}
