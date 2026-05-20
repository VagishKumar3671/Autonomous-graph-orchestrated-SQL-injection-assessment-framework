import logging, re
from urllib.parse import urlparse
logger = logging.getLogger(__name__)

PATTERNS = [re.compile(p, re.IGNORECASE) for p in [
    r"^id$", r".*_id$", r"^user(name)?$", r"^email$", r"^search$", r"^q$", r"^query$",
    r"^keyword$", r"^filter$", r"^sort$", r"^order$", r"^category$", r"^product$",
    r"^item$", r"^page$", r"^limit$", r"^offset$", r"^name$", r"^type$", r"^status$",
    r"^password$", r"^pass$", r"^login$",
]]
SKIP = ["/logout", "/signout", "/static/", "/assets/", "/css/", "/js/", "/images/", "/favicon"]

def extract_candidates(state):
    discovered = state.get("discovered_urls", [])
    target_url = state.get("target_url", "")
    candidates, seen = [], set()
    logger.info(f"[EXTRACT] Filtering {len(discovered)} endpoints")
    for entry in discovered:
        url, params = entry.get("url", ""), entry.get("params", {})
        if not params: continue
        parsed = urlparse(url)
        if parsed.netloc and parsed.netloc != urlparse(target_url).netloc: continue
        if any(s in parsed.path.lower() for s in SKIP): continue
        matching = [n for n in params for p in PATTERNS if p.match(n)]
        if matching:
            key = f"{url}:{sorted(matching)}"
            if key not in seen: seen.add(key); candidates.append({**entry, "target_params": matching, "match_reason": "pattern"})
    if not candidates:
        for entry in discovered:
            url, params = entry.get("url", ""), entry.get("params", {})
            if params and urlparse(url).netloc == urlparse(target_url).netloc:
                key = f"{url}:{sorted(params.keys())}"
                if key not in seen: seen.add(key); candidates.append({**entry, "target_params": list(params.keys()), "match_reason": "fallback"})
    for entry in discovered:
        if entry.get("method") == "POST" and entry.get("params"):
            key = f"POST:{entry['url']}:{sorted(entry['params'].keys())}"
            if key not in seen: seen.add(key); candidates.append({**entry, "target_params": list(entry["params"].keys()), "match_reason": "post"})
    logger.info(f"[EXTRACT] Selected {len(candidates)} candidates")
    return {"candidate_endpoints": candidates, "current_step": "scan"}
