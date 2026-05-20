"""Saves scan artifacts for audit trail and reproducibility."""
import json, os, logging
from datetime import datetime

logger = logging.getLogger(__name__)
ARTIFACTS_DIR = os.path.join(os.path.dirname(os.path.dirname(__file__)), "artifacts")


def save_artifacts(state):
    """Save complete scan state and evidence to artifacts directory."""
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    scan_dir = os.path.join(ARTIFACTS_DIR, f"scan_{ts}")
    os.makedirs(scan_dir, exist_ok=True)

    # Save findings with evidence
    findings = state.get("findings", [])
    findings_clean = []
    for f in findings:
        fc = {k: v for k, v in f.items() if k != "sqlmap_raw"}
        findings_clean.append(fc)
    with open(os.path.join(scan_dir, "findings.json"), "w") as fh:
        json.dump(findings_clean, fh, indent=2, default=str)

    # Save discovered URLs
    with open(os.path.join(scan_dir, "discovered_urls.json"), "w") as fh:
        json.dump(state.get("discovered_urls", []), fh, indent=2)

    # Save candidates
    with open(os.path.join(scan_dir, "candidates.json"), "w") as fh:
        json.dump(state.get("candidate_endpoints", []), fh, indent=2)

    # Save sqlmap raw outputs
    sqlmap_dir = os.path.join(scan_dir, "sqlmap_logs")
    os.makedirs(sqlmap_dir, exist_ok=True)
    for i, result in enumerate(state.get("sqlmap_results", [])):
        with open(os.path.join(sqlmap_dir, f"finding_{i}.txt"), "w") as fh:
            fh.write(result.get("sqlmap_raw", ""))

    # Save scan summary
    summary = {
        "target": state.get("target_url"),
        "date": datetime.now().isoformat(),
        "auth_method": state.get("auth_method"),
        "endpoints_discovered": len(state.get("discovered_urls", [])),
        "candidates_scanned": len(state.get("candidate_endpoints", [])),
        "findings_count": len(findings),
        "confirmed": len([f for f in findings if f.get("status") == "CONFIRMED"]),
        "likely": len([f for f in findings if f.get("status") == "LIKELY"]),
        "possible": len([f for f in findings if f.get("status") == "POSSIBLE"]),
    }
    with open(os.path.join(scan_dir, "summary.json"), "w") as fh:
        json.dump(summary, fh, indent=2)

    logger.info(f"[ARTIFACTS] Saved to {scan_dir}")
    return scan_dir
