import asyncio, logging, requests
from urllib.parse import urljoin
from tools.playwright_runner import PlaywrightRunner
logger = logging.getLogger(__name__)

LOGIN_PATHS = ["/login", "/#/login", "/Login", "/signin", "/sign-in", "/auth/login", "/user/login", "/"]
API_AUTH_PATHS = ["/rest/user/login", "/api/login", "/api/auth/login", "/api/v1/login", "/auth/login", "/login"]

async def _try_form_login(runner, target_url, username, password):
    page = await runner.new_page()
    try:
        for path in LOGIN_PATHS:
            url = urljoin(target_url, path)
            logger.info(f"[AUTH] Trying form at: {url}")
            try:
                await page.goto(url, wait_until="domcontentloaded", timeout=10000)
                await asyncio.sleep(2)
            except: continue
            for sel in ['button[aria-label="Close Welcome Banner"]', 'a.close-dialog', 'button:has-text("Dismiss")', 'button:has-text("OK")', 'button:has-text("Accept")']:
                try:
                    btn = await page.query_selector(sel)
                    if btn: await btn.click(timeout=2000, force=True); await asyncio.sleep(0.5)
                except: pass
            pw = await page.query_selector_all('input[type="password"]')
            if not pw: continue
            ufield = None
            for sel in ['input[name="username"]', 'input[name="email"]', 'input[name="user"]', 'input[type="email"]', 'input[type="text"]']:
                ufield = await page.query_selector(sel)
                if ufield: break
            if not ufield: continue
            await ufield.fill(username); await pw[0].fill(password)
            submit = None
            for sel in ['button[type="submit"]', 'input[type="submit"]', '#loginButton', 'button:has-text("Login")', 'button:has-text("Log in")']:
                submit = await page.query_selector(sel)
                if submit: break
            if submit:
                try: await submit.click(timeout=5000, force=True)
                except: await page.keyboard.press("Enter")
            else: await page.keyboard.press("Enter")
            try: await page.wait_for_load_state("domcontentloaded", timeout=5000); await asyncio.sleep(2)
            except: pass
            pw_after = await page.query_selector_all('input[type="password"]')
            cookies = await runner.get_cookies()
            has_session = any(c["name"].lower() in ("phpsessid","session","token","connect.sid","io") for c in cookies)
            if not pw_after or has_session or page.url != url:
                logger.info(f"[AUTH] Form login OK at {url}"); return True
        return False
    finally: await page.close()

async def _try_rest_api(runner, target_url, username, password):
    for path in API_AUTH_PATHS:
        url = urljoin(target_url, path)
        for payload in [{"email": username, "password": password}, {"username": username, "password": password}]:
            logger.info(f"[AUTH] Trying REST at: {url}")
            try:
                resp = requests.post(url, json=payload, headers={"Content-Type": "application/json"}, timeout=10, verify=False)
                if resp.status_code == 200:
                    data = resp.json()
                    token = data.get("token") or data.get("access_token") or (data.get("authentication", {}) or {}).get("token")
                    if token:
                        logger.info(f"[AUTH] REST login OK at {url}")
                        page = await runner.new_page()
                        try:
                            await page.goto(target_url, wait_until="domcontentloaded", timeout=10000)
                            await page.evaluate(f'document.cookie = "token={token}; path=/"')
                        finally: await page.close()
                        return {"token": token}
            except: continue
    return {}

async def authenticate(state, runner):
    target_url, username, password = state["target_url"], state["username"], state["password"]
    logger.info(f"[AUTH] Starting for {target_url}")
    try:
        if await _try_form_login(runner, target_url, username, password):
            return {"auth_success": True, "auth_method": "form", "cookies": await runner.get_cookies_as_dict(), "auth_token": None, "auth_error": None, "current_step": "crawl", "should_abort": False}
    except Exception as e: logger.warning(f"[AUTH] Form error: {e}")
    try:
        r = await _try_rest_api(runner, target_url, username, password)
        if r.get("token"):
            return {"auth_success": True, "auth_method": "rest_api", "cookies": await runner.get_cookies_as_dict(), "auth_token": r["token"], "auth_error": None, "current_step": "crawl", "should_abort": False}
    except Exception as e: logger.warning(f"[AUTH] REST error: {e}")
    return {"auth_success": False, "auth_method": None, "cookies": {}, "auth_token": None, "auth_error": "Auth failed. Check credentials.", "current_step": "auth", "should_abort": True, "errors": state.get("errors", []) + ["Auth failed"]}
