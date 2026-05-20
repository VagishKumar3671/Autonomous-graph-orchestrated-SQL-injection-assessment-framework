import subprocess, logging, json
logger = logging.getLogger(__name__)

def is_katana_installed():
    try: return subprocess.run(["katana", "-version"], capture_output=True, timeout=5).returncode == 0
    except: return False

def run_katana(target_url, depth=3, cookie_string="", auth_token="", timeout=60):
    if not is_katana_installed(): logger.warning("[KATANA] Not installed"); return []
    cmd = ["katana", "-u", target_url, "-d", str(depth), "-silent", "-jsonl", "-no-color", "-timeout", "10"]
    if cookie_string: cmd.extend(["-H", f"Cookie: {cookie_string}"])
    if auth_token: cmd.extend(["-H", f"Authorization: Bearer {auth_token}"])
    logger.info(f"[KATANA] Running against {target_url}")
    try:
        result = subprocess.run(cmd, capture_output=True, text=True, timeout=timeout)
        urls = []
        for line in result.stdout.strip().split("\n"):
            if not line: continue
            try:
                data = json.loads(line)
                url = data.get("request", {}).get("endpoint", "") or data.get("url", "")
                if url: urls.append(url)
            except: 
                if line.startswith("http"): urls.append(line.strip())
        urls = list(set(urls))
        logger.info(f"[KATANA] Found {len(urls)} URLs")
        return urls
    except: logger.warning("[KATANA] Failed"); return []
