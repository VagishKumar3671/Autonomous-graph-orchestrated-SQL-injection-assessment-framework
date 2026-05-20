import subprocess, logging, json, tempfile, os
logger = logging.getLogger(__name__)

def is_arjun_installed():
    try: return subprocess.run(["arjun", "--help"], capture_output=True, timeout=5).returncode == 0
    except: return False

def run_arjun(url, method="GET", cookie_string="", auth_token="", timeout=60):
    if not is_arjun_installed(): return []
    out = tempfile.mktemp(suffix=".json")
    cmd = ["arjun", "-u", url, "-m", method, "-oJ", out, "-t", "5", "--stable", "-q"]
    if cookie_string: cmd.extend(["--headers", f"Cookie: {cookie_string}"])
    logger.info(f"[ARJUN] Scanning: {url}")
    try:
        subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        if os.path.exists(out):
            with open(out) as f: data = json.load(f)
            params = []
            if isinstance(data, list):
                for e in data: params.extend(e.get("params", []))
            elif isinstance(data, dict): params = data.get("params", [])
            logger.info(f"[ARJUN] Found params: {params}")
            return list(set(params))
        return []
    except: return []
    finally:
        if os.path.exists(out): os.remove(out)

def run_arjun_batch(urls, cookie_string="", auth_token="", timeout_per_url=30):
    if not is_arjun_installed(): return {}
    results = {}
    for url in urls[:10]:
        params = run_arjun(url, cookie_string=cookie_string, timeout=timeout_per_url)
        if params: results[url] = params
    return results
