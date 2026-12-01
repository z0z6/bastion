import asyncio, sys, pathlib
from playwright.async_api import async_playwright
ROOT = pathlib.Path(__file__).resolve().parent.parent
OUT = pathlib.Path(sys.argv[1] if len(sys.argv) > 1 else '/tmp/shots_m'); OUT.mkdir(exist_ok=True, parents=True)
MOCK = (ROOT / 'tools/mock.js').read_text()

async def page_with(b, extra=''):
    ctx = await b.new_context(viewport={'width': 390, 'height': 844}, device_scale_factor=2)
    p = await ctx.new_page()
    errs = []
    p.on('console', lambda m: errs.append(m.text) if m.type == 'error' else None)
    p.on('pageerror', lambda e: errs.append(str(e)))
    await p.add_init_script("window.__MOCK_VAULT__=true;window.__MOCK_UNLOCKED__=true;" + extra + MOCK)
    await p.goto((ROOT / 'src/index.html').as_uri())
    await p.wait_for_timeout(400)
    return p, errs

async def main():
    errs = []
    async with async_playwright() as pw:
        b = await pw.chromium.launch()
        p, e = await page_with(b); errs += e
        await p.screenshot(path=OUT/'m01-algo-home.png', full_page=True)
        for n, f in [('XDC', 'm16-xdc-home'), ('XLM', 'm02-xlm-home'), ('XRP', 'm03-xrp-home'), ('HBAR', 'm04-hbar-home')]:
            await p.click(f'.netbar >> text={n}'); await p.wait_for_timeout(300); await p.screenshot(path=OUT/(f + '.png'), full_page=True)
        await p.click('.hero >> text=Wyślij'); await p.wait_for_timeout(200)
        await p.fill('input.mono', '0.0.800'); await p.fill('input[inputmode=decimal]', '25'); await p.wait_for_timeout(300)
        await p.screenshot(path=OUT/'m05-hbar-send.png', full_page=True)
        await p.click('text=Przejrzyj transakcję'); await p.wait_for_timeout(300); await p.screenshot(path=OUT/'m06-hbar-review.png', full_page=True)
        p, e = await page_with(b); errs += e
        await p.click('.netbar >> text=HBAR'); await p.wait_for_timeout(200); await p.click('.nav >> text=Ochrona'); await p.wait_for_timeout(400)
        await p.screenshot(path=OUT/'m07-hbar-security.png', full_page=True)
        await p.click('.netbar >> text=XRP'); await p.wait_for_timeout(400); await p.screenshot(path=OUT/'m08-xrp-security.png')
        p, e = await page_with(b); errs += e
        await p.click('.netbar >> text=XLM'); await p.wait_for_timeout(300); await p.click('.hero >> text=Tokeny'); await p.wait_for_timeout(300)
        await p.screenshot(path=OUT/'m09-xlm-tokens.png', full_page=True)
        await p.click('.hero >> text=Odbierz') if False else None
        p, e = await page_with(b); errs += e
        await p.click('.netbar >> text=HBAR'); await p.wait_for_timeout(300); await p.click('.hero >> text=Odbierz'); await p.wait_for_timeout(300)
        await p.screenshot(path=OUT/'m10-hbar-receive.png', full_page=True)
        p, e = await page_with(b); errs += e
        await p.click('.nav >> text=Ustawienia'); await p.wait_for_timeout(300); await p.click('text=Nowe konto'); await p.wait_for_timeout(200)
        await p.screenshot(path=OUT/'m11-new-account.png')
        p, e = await page_with(b, 'window.__MOCK_PROP__=2;'); errs += e
        await p.wait_for_timeout(2600); await p.screenshot(path=OUT/'m12-wc-proposal-multi.png')
        p, e = await page_with(b, 'window.__MOCK_REQ__=2;'); errs += e
        await p.wait_for_timeout(2600); await p.screenshot(path=OUT/'m13-wc-request-hbar.png', full_page=True)
        p, e = await page_with(b); errs += e
        await p.click('.nav >> text=dAppy'); await p.wait_for_timeout(400); await p.screenshot(path=OUT/'m14-dapps.png')
        p, e = await page_with(b); errs += e
        await p.click('.nav >> text=Ustawienia'); await p.wait_for_timeout(400); await p.screenshot(path=OUT/'m15-settings.png', full_page=True)
        p, e = await page_with(b); errs += e
        await p.click('.netbar >> text=XDC'); await p.wait_for_timeout(200); await p.click('.nav >> text=Ochrona'); await p.wait_for_timeout(400)
        await p.screenshot(path=OUT/'m17-xdc-security.png', full_page=True)
        p, e = await page_with(b); errs += e
        await p.click('.netbar >> text=XDC'); await p.wait_for_timeout(300); await p.click('.hero >> text=Odbierz'); await p.wait_for_timeout(300)
        await p.screenshot(path=OUT/'m18-xdc-receive.png', full_page=True)
        p, e = await page_with(b, 'window.__MOCK_REQ__=3;'); errs += e
        await p.wait_for_timeout(2600); await p.screenshot(path=OUT/'m19-wc-request-xdc.png', full_page=True)
        p, e = await page_with(b); errs += e
        for n, f in [('IOTA', 'm20-iota-home'), ('ADA', 'm21-ada-home')]:
            await p.click(f'.netbar >> text={n}'); await p.wait_for_timeout(300); await p.screenshot(path=OUT/(f + '.png'), full_page=True)
        await p.click('.hero >> text=Wyślij'); await p.wait_for_timeout(200)
        await p.click('.opt >> text=SNEK'); await p.fill('input.mono', 'addr1qxck39zd0u9rqegnwu9tm7z5h4v8z0dk9u5vksey9t6c3fql0q2pz'); await p.fill('input[inputmode=decimal]', '25000'); await p.wait_for_timeout(300)
        await p.screenshot(path=OUT/'m22-ada-send.png', full_page=True)
        await p.click('text=Przejrzyj transakcję'); await p.wait_for_timeout(300); await p.screenshot(path=OUT/'m23-ada-review.png', full_page=True)
        p, e = await page_with(b); errs += e
        await p.click('.netbar >> text=ADA'); await p.wait_for_timeout(200); await p.click('.nav >> text=Ochrona'); await p.wait_for_timeout(400)
        await p.screenshot(path=OUT/'m24-ada-security.png', full_page=True)
        p, e = await page_with(b); errs += e
        await p.click('.netbar >> text=IOTA'); await p.wait_for_timeout(300); await p.click('.hero >> text=Odbierz'); await p.wait_for_timeout(300)
        await p.screenshot(path=OUT/'m25-iota-receive.png', full_page=True)
        p, e = await page_with(b); errs += e
        await p.click('.netbar >> text=ADA'); await p.wait_for_timeout(300); await p.click('.hero >> text=Tokeny'); await p.wait_for_timeout(300)
        await p.screenshot(path=OUT/'m26-ada-tokens.png', full_page=True)
        p, e = await page_with(b, 'window.__MOCK_REQ__=4;'); errs += e
        await p.wait_for_timeout(2600); await p.screenshot(path=OUT/'m27-wc-request-ada.png', full_page=True)
        await b.close()
    print('errors:', errs)
asyncio.run(main())
