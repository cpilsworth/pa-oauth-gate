"""Run against a sibling Poppy checkout, synthetic EDS markup and an isolated Worker."""
import json
import os
from pathlib import Path
import subprocess
from urllib.parse import urlsplit
from playwright.sync_api import sync_playwright

poppy = Path(os.getenv('POPPY_DIR', '../poppy')).resolve()
pages = {
    '/orders/o42/cancel': '<div class="order-cancellation"><div><div>Order</div><div>O42</div></div></div>',
    '/orders/o42': '<div class="order-detail"><div><div>Order</div><div>O42</div></div></div>',
    '/orders': '<div class="order-history"><div><div>O42</div></div></div>',
    '/account/security': '<h1>Account security</h1>',
}
assert (poppy / 'blocks/agent-access/agent-access.js').is_file(), 'Set POPPY_DIR to the Phase 6 Poppy checkout'
with subprocess.Popen(['node', 'scripts/retail-runtime.mjs'], text=True, stdin=subprocess.PIPE,
                      stdout=subprocess.PIPE) as runtime, sync_playwright() as playwright:
    try:
        fixture = json.loads(runtime.stdout.readline())
        site = fixture['site']
        browser = playwright.chromium.launch(executable_path=os.getenv('CHROMIUM'))
        page = browser.new_page(viewport={'width': 375, 'height': 812})
        page.set_default_timeout(7000)
        errors = []
        page.on('pageerror', lambda e: errors.append(str(e)))
        name, value = fixture['cookie'].split('=', 1)
        page.context.add_cookies([dict(name=name, value=value, url=site, secure=True, httpOnly=True)])

        def serve(route):
            request = route.request
            if not request.url.startswith(site + '/'):
                return route.abort()
            path = urlsplit(request.url).path
            if path.startswith('/api/'):
                headers = {k: v for k, v in request.all_headers().items()
                           if k in ('cookie', 'origin', 'content-type')}
                command = dict(path=path, method=request.method, headers=headers, body=request.post_data)
                runtime.stdin.write(json.dumps(command) + '\n')
                runtime.stdin.flush()
                return route.fulfill(content_type='application/json', **json.loads(runtime.stdout.readline()))
            if path in pages:
                return route.fulfill(content_type='text/html', body=f"""<!doctype html>
                    <meta name="viewport" content="width=device-width,initial-scale=1">
                    <link rel="stylesheet" href="/styles/styles.css">
                    <script type="module" src="/scripts/scripts.js"></script>
                    <header></header><main><div>{pages[path]}</div></main><footer></footer>""")
            if path in ('/styles/lazy-styles.css', '/styles/fonts.css') or (
                    path.endswith('.css') and path.startswith(('/blocks/header/', '/blocks/footer/'))):
                return route.fulfill(content_type='text/css', body='')
            if path.startswith(('/blocks/header/', '/blocks/footer/', '/scripts/consent-check')):
                return route.fulfill(content_type='text/javascript', body='export default function noop() {}')
            file = (poppy / path.lstrip('/')).resolve()
            if file.is_relative_to(poppy) and file.is_file() and file.suffix in ('.js', '.css'):
                return route.fulfill(path=file)
            return route.fulfill(status=404)

        page.route('**/*', serve)
        def click(name):
            page.get_by_role('button', name=name, exact=True).click()

        page.goto(site + '/orders/o42/cancel')
        page.get_by_role('checkbox').check()
        click('Request cancellation')
        page.get_by_text('Review cancellation', exact=True).click()
        page.get_by_text('Cancel order O42?', exact=True).wait_for()
        assert page.evaluate('document.body.scrollWidth') <= 375
        click('Disconnect agent')
        click('Keep connected')
        click('Disconnect agent')
        click('Confirm disconnect')
        page.get_by_text('No active connections.').wait_for()
        click('Confirm cancellation of O42')
        page.get_by_text('Order O42 has been cancelled.').wait_for()
        page.goto(site + '/orders')
        page.get_by_text('Cancelled', exact=True).wait_for()
        page.get_by_role('link', name='O42').click()
        page.get_by_text('Cancelled', exact=True).wait_for()
        assert not errors, errors
        browser.close()
        print('Retail journey passed in Chromium and workerd')
    finally:
        runtime.stdin.close()
