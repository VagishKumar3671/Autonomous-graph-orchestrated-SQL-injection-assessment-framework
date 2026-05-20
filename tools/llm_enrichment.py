"""
LLM Enrichment Tool v2  —  Task 4: Structured JSON-only output.

Rules:
  - LLM returns JSON only. No free text.
  - LLM is WRITER, not judge.
  - LLM must use supplied evidence only.
  - LLM never decides status/confidence/exploitability.
  - Only recommend prepared statements.
  - If Ollama unavailable, silently skip enrichment.
"""

import logging
import json
import re
import requests

logger = logging.getLogger(__name__)
OLLAMA_URL = "http://localhost:11434/api/generate"
OLLAMA_MODEL = "llama3"

# ── Task 4: Structured prompt — JSON only, no inference ──────────────────────
PROMPT = """\
You are a security report writer. You will be given evidence of a SQL injection finding.
Your job is ONLY to write clear, concise descriptions based on the provided evidence.

RULES (mandatory):
- Return ONLY valid JSON. No prose outside the JSON.
- Do NOT change the status, confidence, or severity — those are already decided.
- Do NOT infer exploitability beyond what the evidence shows.
- Do NOT recommend parameterization as "check" — only recommend prepared statements.
- Use the evidence supplied. Do NOT hallucinate.

Finding:
  Endpoint:   {endpoint}
  Parameter:  {parameter}
  Type:       {injection_type}
  Status:     {status}
  Confidence: {confidence}%
  Critical DB Error: {critical_error}
  Error snippet: {error_snippet}
  Validation: boolean={boolean_validated}, timing={time_validated}, error={error_validated}, diff={diff_validated}

Return EXACTLY this JSON (no extra keys, no markdown):
{{
  "explanation": "2-3 sentence factual description of what was observed and why it is significant.",
  "fix_suggestion": "Use parameterized queries / prepared statements for the '{parameter}' parameter. Disable verbose DB error messages in production."
}}"""


def enrich_finding(f: dict) -> dict:
    """Enrich a single finding with structured LLM output."""
    try:
        error_snippet = ""
        critical_ev = f.get("evidence", {}).get("critical_db_error", {})
        if critical_ev:
            error_snippet = critical_ev.get("error_snippet", "")
        elif f.get("evidence", {}).get("error", {}).get("critical_error"):
            error_snippet = f["evidence"]["error"]["critical_error"]

        prompt_vars = {
            "endpoint": f.get("endpoint", ""),
            "parameter": f.get("parameter", ""),
            "injection_type": f.get("injection_type", "unknown"),
            "status": f.get("status", ""),
            "confidence": f.get("confidence", 0),
            "critical_error": f.get("critical_error", False),
            "error_snippet": error_snippet[:200] if error_snippet else "none",
            "boolean_validated": f.get("boolean_validated", False),
            "time_validated": f.get("time_validated", False),
            "error_validated": f.get("error_validated", False),
            "diff_validated": f.get("diff_validated", False),
        }
        filled_prompt = PROMPT.format(**prompt_vars)

        resp = requests.post(
            OLLAMA_URL,
            json={
                "model": OLLAMA_MODEL,
                "prompt": filled_prompt,
                "stream": False,
                "options": {"temperature": 0.1},  # low temp = factual
            },
            timeout=30,
        )

        if resp.status_code != 200:
            logger.warning(f"[ENRICH] Ollama returned {resp.status_code}")
            return f

        raw = resp.json().get("response", "").strip()

        # Extract JSON from response (handles markdown code fences too)
        m = re.search(r"\{.*\}", raw, re.DOTALL)
        if not m:
            logger.warning(f"[ENRICH] No JSON in LLM response: {raw[:100]}")
            return f

        data = json.loads(m.group())

        # ── Strict: only accept explanation + fix_suggestion ──
        if "explanation" in data:
            f["explanation"] = str(data["explanation"])
        if "fix_suggestion" in data:
            f["fix_suggestion"] = str(data["fix_suggestion"])

        # ── Never let LLM overwrite security decisions ──
        # (status, confidence, confidence_breakdown are untouched)

        logger.info(f"[ENRICH] Enriched '{f.get('parameter')}' at {f.get('endpoint')}")

    except json.JSONDecodeError as e:
        logger.warning(f"[ENRICH] JSON parse error: {e}")
    except Exception as e:
        logger.warning(f"[ENRICH] Failed: {e}")

    return f


def enrich_findings(findings: list) -> list:
    if not findings:
        return findings

    # Only enrich CONFIRMED and LIKELY — don't waste tokens on FALSE_POSITIVE
    eligible = [f for f in findings if f.get("status") in ("CONFIRMED", "LIKELY")]
    if not eligible:
        logger.info("[ENRICH] No CONFIRMED/LIKELY findings to enrich")
        return findings

    # Check Ollama availability
    try:
        resp = requests.get("http://localhost:11434/api/tags", timeout=3)
        if resp.status_code != 200:
            logger.warning("[ENRICH] Ollama unavailable, skipping LLM enrichment")
            return findings
    except Exception:
        logger.warning("[ENRICH] Ollama not reachable, skipping LLM enrichment")
        return findings

    logger.info(f"[ENRICH] Enriching {len(eligible)} findings (CONFIRMED/LIKELY only)")
    for f in findings:
        if f.get("status") in ("CONFIRMED", "LIKELY"):
            enrich_finding(f)

    return findings
