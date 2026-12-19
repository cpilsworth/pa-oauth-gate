from playwright.sync_api import sync_playwright
from pathlib import Path
import os,tempfile
folder=tempfile.TemporaryDirectory()
log=Path(folder.name)/'run.json'
with sync_playwright() as p:
 b=p.chromium.launch(executable_path=os.environ.get('CHROMIUM'),args=['--no-sandbox'])
 t=b.new_page(viewport={'width':1280,'height':950})
 t.set_default_timeout(2000)
 t.on('pageerror',lambda e:print('ERROR',e))
 t.goto(Path('dist/Delegated-Access-TS.html').resolve().as_uri())
 for i in range(24):
  t.select_option('#scene',str(i));t.locator('#log button').last.click()
  assert ('1 commit' in t.inner_text('#graph'))==(i in [0,15,19,21]),i
 t.select_option('#scene','0')
 t.click('[data-i="13"]')

 t.click('[data-k=disconnect]');t.click('#next')
 assert '0 commits' in t.inner_text('#graph') and '401' in t.inner_text('#graph')
 with t.expect_download() as d:t.click('#ex')
 d.value.save_as(log)
 snapshot=t.inner_text('#graph')
 t.click('#reset');t.set_input_files('#file',log);t.wait_for_function("document.querySelector('#count').textContent.includes('15 /')")
 assert t.inner_text('#graph')==snapshot
 t.set_viewport_size({'width':375,'height':810})
 assert t.evaluate('document.body.scrollWidth')<=375
 print('OK')
