from playwright.async_api import async_playwright, Browser, BrowserContext, Page


class PlaywrightRunner:
    def __init__(self):
        self._playwright = None
        self._browser = None
        self._context = None

    async def start(self):
        self._playwright = await async_playwright().start()
        self._browser = await self._playwright.chromium.launch(headless=True)
        self._context = await self._browser.new_context(
            ignore_https_errors=True,
            user_agent="Mozilla/5.0 (X11; Linux x86_64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/120.0.0.0 Safari/537.36",
        )

    async def new_page(self) -> Page:
        if not self._context: await self.start()
        return await self._context.new_page()

    async def get_cookies(self): return await self._context.cookies() if self._context else []
    async def get_cookies_as_dict(self): return {c["name"]: c["value"] for c in await self.get_cookies()}
    async def get_cookie_string(self): return "; ".join(f'{c["name"]}={c["value"]}' for c in await self.get_cookies())

    async def close(self):
        for obj in [self._context, self._browser, self._playwright]:
            if obj:
                try: await obj.close() if hasattr(obj, 'close') else await obj.stop()
                except: pass
