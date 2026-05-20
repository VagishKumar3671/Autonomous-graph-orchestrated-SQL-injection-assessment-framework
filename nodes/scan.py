"""
Scan Node v3 — Hardened
- sqlmap runs first (signal booster)
- ALL parameterized candidates also go directly to validation
  (validation is the source of truth, not sqlmap)
- sqlmap timeout/failure no longer silently drops endpoints
"""

import logging
from concurrent.futures import ThreadPoolExecutor, as_completed
from urllib.parse import urlencode, urlparse, parse_qs, urlunparse
from tools.sqlmap_runner import run_sqlmap
from tools.sqlmap_parser import parse_sqlmap_output

logger = logging.getLogger(__name__)
MAX_PARALLEL = 3


def _build_url(endpoint):
    url = endpoint["url"]
    params = endpoint.get("params", {})
    target_params = endpoint.get("target_params", list(params.keys()))
    parsed = urlparse(url)
    if endpoint.get("method", "GET") == "GET":
        existing = parse_qs(parsed.query)
        for p in target_params:
            if p not in existing:
                existing[p] = [params.get(p, "1")]
        query = urlencode({k: v[0] if isinstance(v, list) else v for k, v in existing.items()})
        return urlunparse(parsed._replace(query=query))
    return url


def _scan_single(ep, cookie_str, timeout, risk, level):
    """
    Scan one endpoint with sqlmap.
    Returns list of sqlmap findings (may be empty — that's OK).
    The validation layer will independently verify all candidates.
    """
    url = _build_url(ep)
    method = ep.get("method", "GET")
    params = ep.get("params", {})
    target_params = ep.get("target_params", list(params.keys()))
    post_data = urlencode(params) if method == "POST" else ""

    logger.info(f"[SCAN] {method} {url}")
    sqlmap_result = run_sqlmap(
        url=url, cookie_string=cookie_str,
        method=method, post_data=post_data,
        timeout=timeout, risk=risk, level=level,
    )

    results = []

    if sqlmap_result["is_vulnerable"]:
        logger.info(f"[SCAN] sqlmap CONFIRMED VULNERABLE: {url}")
        parsed = parse_sqlmap_output(sqlmap_result["stdout"])

        if not parsed:
            # sqlmap flagged vulnerable but parser found no structured data
            parsed = [{
                "parameter": target_params[0] if target_params else "unknown",
                "injection_type": "detected by sqlmap",
                "dbms": "", "payload": "",
            }]

        for f in parsed:
            results.append({
                "endpoint": url,
                "parameter": f.get("parameter", target_params[0] if target_params else "unknown"),
                "injection_type": f.get("injection_type", "unknown"),
                "dbms": f.get("dbms", ""),
                "payload": f.get("payload", ""),
                "sqlmap_raw": sqlmap_result["stdout"][-2000:],
                "sqlmap_confirmed": True,
            })
    else:
        # sqlmap did not confirm — still pass candidates to validation
        # with sqlmap_confirmed=False so confidence calc treats it correctly
        logger.info(f"[SCAN] sqlmap: no finding for {url} — queuing for direct validation")
        for param in target_params:
            results.append({
                "endpoint": url,
                "parameter": param,
                "injection_type": "unknown",
                "dbms": "",
                "payload": "",
                "sqlmap_raw": "",
                "sqlmap_confirmed": False,  # ← validation is the judge
            })

    return results


def scan_endpoints(state):
    candidates = state.get("candidate_endpoints", [])
    cookies = state.get("cookies", {})
    auth_token = state.get("auth_token")
    timeout = state.get("_sqlmap_timeout", 120)
    risk = state.get("_risk", 2)
    level = state.get("_level", 3)

    cookie_str = "; ".join(f"{k}={v}" for k, v in cookies.items())
    if auth_token:
        cookie_str = f"{cookie_str}; token={auth_token}" if cookie_str else f"token={auth_token}"

    all_results = []
    seen_keys = set()
    total = len(candidates)
    logger.info(f"[SCAN] Scanning {total} candidates (risk={risk}, level={level}, parallel={MAX_PARALLEL})")

    with ThreadPoolExecutor(max_workers=MAX_PARALLEL) as pool:
        futures = {}
        for i, ep in enumerate(candidates):
            future = pool.submit(_scan_single, ep, cookie_str, timeout, risk, level)
            futures[future] = (i, ep)

        for future in as_completed(futures):
            i, ep = futures[future]
            try:
                results = future.result()
                for r in results:
                    # Deduplicate by endpoint path + parameter
                    dk = f"{urlparse(r['endpoint']).path}:{r['parameter']}"
                    if dk not in seen_keys:
                        seen_keys.add(dk)
                        all_results.append(r)
            except Exception as e:
                logger.warning(f"[SCAN] Error scanning {ep.get('url', '?')}: {e}")

    sqlmap_hits = sum(1 for r in all_results if r.get("sqlmap_confirmed"))
    logger.info(f"[SCAN] Total candidates to validate: {len(all_results)} "
                f"(sqlmap confirmed: {sqlmap_hits}, direct-validation: {len(all_results) - sqlmap_hits})")
    return {"sqlmap_results": all_results, "scan_error": None, "current_step": "validate"}
