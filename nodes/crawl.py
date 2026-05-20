import asyncio, logging, requests
from urllib.parse import urljoin, urlparse, parse_qs
from tools.playwright_runner import PlaywrightRunner
from tools.katana_runner import run_katana, is_katana_installed
from tools.arjun_runner import run_arjun_batch, is_arjun_installed
logger = logging.getLogger(__name__)
PAGE_TIMEOUT = 10000

def _same_origin(url, base):
    try: return urlparse(url).netloc == urlparse(base).netloc
    except: return False

def _is_static(url):
    p = urlparse(url).path.lower()
    return any(p.endswith(e) for e in (".js",".css",".png",".jpg",".gif",".svg",".ico",".woff",".woff2",".ttf",".map")) or any(d in p for d in ("/assets/","/static/","/node_modules/","/socket.io/"))

KNOWN_ENDPOINTS = [
    ("/rest/products/search?q=test", "GET"), ("/rest/products/search?q=apple", "GET"),
    ("/api/Products/1", "GET"), ("/api/Users/1", "GET"), ("/api/Feedbacks/", "GET"),
    ("/rest/products/1/reviews", "GET"), ("/rest/basket/1", "GET"), ("/api/Challenges/", "GET"),
    ("/api/Complaints/", "GET"), ("/api/SecurityQuestions/", "GET"),
    ("/vulnerabilities/sqli/?id=1&Submit=Submit", "GET"), ("/vulnerabilities/sqli_blind/?id=1&Submit=Submit", "GET"),
]

async def _crawl_pages(runner, target_url, max_depth, max_pages):
    visited, to_visit, discovered, seen = set(), [(target_url, 0)], [], set()
    page = await runner.new_page()
    try:
        while to_visit and len(visited) < max_pages:
            url, depth = to_visit.pop(0)
            norm = f"{urlparse(url).scheme}://{urlparse(url).netloc}{urlparse(url).path.rstrip('/')}"
            if norm in visited or not _same_origin(url, target_url) or _is_static(url): continue
            visited.add(norm)
            logger.info(f"[CRAWL] Page ({len(visited)}/{max_pages}): {url}")
            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=PAGE_TIMEOUT)
                await asyncio.sleep(2)
            except: continue
            if len(visited) == 1:
                for sel in ['button[aria-label="Close Welcome Banner"]', 'a.close-dialog', 'button:has-text("Dismiss")']:
                    try:
                        btn = await page.query_selector(sel)
                        if btn: await btn.click(timeout=2000, force=True); await asyncio.sleep(0.3)
                    except: pass
            parsed = urlparse(url)
            params = parse_qs(parsed.query)
            if params:
                key = f"GET:{norm}:{sorted(params.keys())}"
                if key not in seen: seen.add(key); discovered.append({"url": url, "method": "GET", "params": {k:v[0] for k,v in params.items()}, "source": "page"})
            try:
                forms = await page.evaluate("()=>Array.from(document.querySelectorAll('form')).map(f=>({action:f.action||'',method:(f.method||'GET').toUpperCase(),inputs:Array.from(f.querySelectorAll('input,select,textarea')).map(i=>({name:i.name,type:i.type,value:i.value})).filter(i=>i.name)}))")
                for form in forms:
                    furl = form["action"] or url
                    if not furl.startswith("http"): furl = urljoin(url, furl)
                    fp = {i["name"]:i["value"] for i in form["inputs"]}
                    if fp and _same_origin(furl, target_url):
                        key = f"{form['method']}:{furl}:{sorted(fp.keys())}"
                        if key not in seen: seen.add(key); discovered.append({"url": furl, "method": form["method"], "params": fp, "source": "form"})
            except: pass
            if depth < max_depth:
                try:
                    links = await page.eval_on_selector_all("a[href]", "els=>els.map(e=>e.href)")
                    for l in links:
                        if _same_origin(l, target_url) and not _is_static(l): to_visit.append((l, depth+1))
                except: pass
    finally: await page.close()
    return discovered, visited

def _probe_api(target_url, cookies, auth_token):
    discovered = []
    headers = {}
    if cookies: headers["Cookie"] = "; ".join(f"{k}={v}" for k,v in cookies.items())
    if auth_token: headers["Authorization"] = f"Bearer {auth_token}"
    for path, method in KNOWN_ENDPOINTS:
        url = urljoin(target_url, path)
        try:
            r = requests.get(url, headers=headers, timeout=5, verify=False, allow_redirects=False) if method=="GET" else requests.post(url, headers=headers, timeout=5, verify=False, json={})
            if r.status_code in (200,401,403,500):
                parsed = urlparse(url)
                params = parse_qs(parsed.query)
                if params:
                    discovered.append({"url": url, "method": method, "params": {k:v[0] for k,v in params.items()}, "source": "api_probe"})
                    logger.info(f"[CRAWL] API: {url} ({r.status_code})")
        except: pass
    return discovered

async def crawl(state, runner, max_depth=3, max_pages=100):
    target_url = state["target_url"]
    cookies, auth_token = state.get("cookies", {}), state.get("auth_token")
    logger.info(f"[CRAWL] Starting 5-strategy crawl of {target_url}")
    all_eps, seen = [], set()
    def _add(eps):
        for ep in eps:
            key = f"{ep['method']}:{ep['url']}:{sorted(ep.get('params',{}).keys())}"
            if key not in seen: seen.add(key); all_eps.append(ep)
    # 1: Pages
    try: page_eps, _ = await _crawl_pages(runner, target_url, max_depth, max_pages); _add(page_eps); logger.info(f"[CRAWL] Pages: {len(page_eps)}")
    except Exception as e: logger.error(f"[CRAWL] Pages failed: {e}")
    # 2: API probe
    try: api_eps = _probe_api(target_url, cookies, auth_token); _add(api_eps); logger.info(f"[CRAWL] API: {len(api_eps)}")
    except Exception as e: logger.error(f"[CRAWL] API failed: {e}")
    # 3: Katana
    if is_katana_installed():
        try:
            cs = "; ".join(f"{k}={v}" for k,v in cookies.items())
            for url in run_katana(target_url, depth=max_depth, cookie_string=cs, auth_token=auth_token or ""):
                if _same_origin(url, target_url) and not _is_static(url):
                    params = parse_qs(urlparse(url).query)
                    if params: _add([{"url": url, "method": "GET", "params": {k:v[0] for k,v in params.items()}, "source": "katana"}])
        except: pass
    else: logger.info("[CRAWL] Katana not installed, skipping")
    # 4: Arjun
    if is_arjun_installed():
        try:
            cs = "; ".join(f"{k}={v}" for k,v in cookies.items())
            base_urls = list(set(f"{urlparse(e['url']).scheme}://{urlparse(e['url']).netloc}{urlparse(e['url']).path}" for e in all_eps if _same_origin(e['url'], target_url)))[:10]
            for url, params in run_arjun_batch(base_urls, cookie_string=cs).items():
                if params: _add([{"url": url, "method": "GET", "params": {p:"1" for p in params}, "source": "arjun"}])
        except: pass
    else: logger.info("[CRAWL] Arjun not installed, skipping")
    logger.info(f"[CRAWL] Total: {len(all_eps)} endpoints")
    for ep in all_eps: logger.info(f"[CRAWL]   {ep['method']} {ep['url']} ({ep['source']})")
    return {"discovered_urls": all_eps, "crawl_error": None, "current_step": "extract"}
