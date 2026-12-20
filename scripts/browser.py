from playwright.sync_api import sync_playwright
from pathlib import Path
import os,tempfile
folder=tempfile.TemporaryDirectory()
log=Path(folder.name)/'run.json'
with sync_playwright() as p:
 b=p.chromium.launch(executable_path=os.environ.get('CHROMIUM'),args=['--no-sandbox'])
 t=b.new_page(viewport={'width':1280,'height':950})
 t.set_default_timeout(10000)
 t.on('pageerror',lambda e:print('ERROR',e))
 t.goto(Path('dist/Delegated-Access-TS.html').resolve().as_uri())
 for i in range(24):
  t.select_option('#scene',str(i));t.locator('#log button').last.click()
  assert ('1 commit' in t.inner_text('#graph'))==(i in [0,15,19,21]),i
 t.select_option('#scene','0')
 t.locator("#log button").filter(has_text="Confirm with MFA").click()

 t.click('[data-k=disconnect]');t.click('#next')
 assert '0 commits' in t.inner_text('#graph') and '401' in t.inner_text('#graph')
 with t.expect_download() as d:t.click('#ex')
 d.value.save_as(log)
 snapshot=t.inner_text('#graph')
 position=t.inner_text('#count')
 t.click('#reset');t.set_input_files('#file',log)
 t.wait_for_function("expected => document.querySelector('#count').innerText===expected",arg=position)
 assert t.inner_text('#graph')==snapshot
 t.set_viewport_size({'width':375,'height':810})
 assert t.evaluate('document.body.scrollWidth')<=375
 t.click('#switch')
 assert 'D11' in t.inner_text('#agentResult')
 assert t.evaluate('document.body.scrollWidth')<=375
 t.set_viewport_size({'width':1280,'height':960})
 t.fill('#facts','{"amountMinor":12000,"currency":"GBP","allowanceMinor":15000}')
 assert 'D10' in t.inner_text('#agentResult')
 assert 'D11' in t.inner_text('#customerResult')
 t.fill('#facts','{}')
 assert 'D01' in t.inner_text('#agentResult')
 t.select_option('#service',label='Banking')
 t.select_option('#authority','missing')
 assert 'D08' in t.inner_text('#agentResult')
 t.select_option('#authority','full')
 t.select_option('#service',label='Retail')
 assert 'D10' in t.inner_text('#agentResult')
 t.fill('#contract','{}')
 t.click('#compile')
 assert t.inner_text('#problem')
 t.click('#restore')
 assert 'D10' in t.inner_text('#agentResult')
 print('OK')
