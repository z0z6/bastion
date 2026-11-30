import asyncio, sys, pathlib
from playwright.async_api import async_playwright
ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else '/tmp/shots'); OUT.mkdir(exist_ok=True, parents=True)
MOCK = (ROOT / 'tools/mock.js').read_text()

async def page_with(b, vault, unlocked, extra=''):
    ctx = await b.new_context(viewport={'width': 390, 'height': 844}, device_scale_factor=2)
    p = await ctx.new_page()
    errs = []
    p.on('console', lambda m: errs.append(m.text) if m.type == 'error' else None)
    p.on('pageerror', lambda e: errs.append(str(e)))
    await p.add_init_script(f"window.__MOCK_VAULT__={str(vault).lower()};window.__MOCK_UNLOCKED__={str(unlocked).lower()};" + extra + MOCK)
    await p.goto((ROOT / 'src/index.html').as_uri())
    await p.wait_for_timeout(400)
    return p, errs

async def main():
    async with async_playwright() as pw:
        b = await pw.chromium.launch()
        p, e1 = await page_with(b, False, False); await p.screenshot(path=OUT/'01-welcome.png')
        await p.click('text=Utwórz nowy portfel'); await p.fill('input[autocomplete=new-password] >> nth=0', 'Kwantowy-Bastion-2026!'); await p.wait_for_timeout(100)
        await p.screenshot(path=OUT/'02-create.png')
        p, e2 = await page_with(b, True, False); await p.screenshot(path=OUT/'03-unlock.png')
        p, e3 = await page_with(b, True, True); await p.wait_for_timeout(300); await p.screenshot(path=OUT/'04-home.png')
        await p.click('text=Wyślij'); await p.wait_for_timeout(200)
        await p.fill('input.mono', 'K6R2T5MOVQ7QEJHBJXAOZH3TWB6BAYE3ZRYSMQG7QMZXDGXSPWQNBNFUMY'); await p.click('text=USD Coin'); await p.fill('input[inputmode=decimal]', '120'); await p.wait_for_timeout(400)
        await p.screenshot(path=OUT/'05-send.png')
        await p.click('text=Przejrzyj transakcję'); await p.wait_for_timeout(300); await p.screenshot(path=OUT/'06-review.png')
        p, e4 = await page_with(b, True, True); await p.wait_for_timeout(300); await p.click('text=Ochrona'); await p.wait_for_timeout(400); await p.screenshot(path=OUT/'07-security.png', full_page=True)
        await p.click('.nav >> text=Portfel'); await p.wait_for_timeout(200); await p.click('text=Odbierz'); await p.wait_for_timeout(300); await p.screenshot(path=OUT/'08-receive.png')
        p, e5 = await page_with(b, True, True); await p.click('.acct-pill'); await p.wait_for_timeout(150); await p.click('text=Stare konto Pera'); await p.wait_for_timeout(300); await p.screenshot(path=OUT/'09-classic.png')
        await p.click('text=Ochrona'); await p.wait_for_timeout(300); await p.screenshot(path=OUT/'10-security-classic.png')
        p, e6 = await page_with(b, False, False); await p.click('text=Utwórz nowy portfel')
        await p.fill('input[autocomplete=new-password] >> nth=0', 'Kwantowy-Bastion-2026!'); await p.fill('input[autocomplete=new-password] >> nth=1', 'Kwantowy-Bastion-2026!')
        await p.click('text=Utwórz portfel'); await p.wait_for_timeout(300); await p.screenshot(path=OUT/'11-words.png')
        p, e7 = await page_with(b, True, True); await p.click('.nav >> text=Ustawienia'); await p.wait_for_timeout(300); await p.screenshot(path=OUT/'12-settings.png', full_page=True)
        p, e8 = await page_with(b, True, True); await p.wait_for_timeout(300); await p.click('.hero >> text=Wymień'); await p.wait_for_timeout(200)
        await p.fill('input[inputmode=decimal]', '100'); await p.click('text=Pobierz wycenę'); await p.wait_for_timeout(300); await p.screenshot(path=OUT/'13-swap-quote.png', full_page=True)
        await p.click('text=Przejrzyj wymianę'); await p.wait_for_timeout(300); await p.screenshot(path=OUT/'14-swap-review.png', full_page=True)
        p, e9 = await page_with(b, True, True); await p.click('.nav >> text=dAppy'); await p.wait_for_timeout(400); await p.screenshot(path=OUT/'15-dapps.png')
        p, e10 = await page_with(b, True, True, 'window.__MOCK_PROP__=1;'); await p.wait_for_timeout(2600); await p.screenshot(path=OUT/'16-wc-proposal.png')
        p, e11 = await page_with(b, True, True, 'window.__MOCK_REQ__=1;'); await p.wait_for_timeout(2600); await p.screenshot(path=OUT/'17-wc-request.png')
        p, e12 = await page_with(b, True, False, 'window.__MOCK_PIN__=1;'); await p.wait_for_timeout(600); await p.screenshot(path=OUT/'18-pin.png')
        p, e13 = await page_with(b, True, True); await p.click('.nav >> text=Ustawienia'); await p.wait_for_timeout(400); await p.screenshot(path=OUT/'19-settings.png', full_page=True)
        print('errors:', e1+e2+e3+e4+e5+e6+e7+e8+e9+e10+e11+e12+e13)
        await b.close()
asyncio.run(main())
