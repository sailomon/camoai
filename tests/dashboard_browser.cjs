// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

// Optional real-browser regressions. All requests stay on the test proxy's loopback origin.
const assert = require('node:assert/strict');
const {spawn} = require('node:child_process');
const {once} = require('node:events');
const fs = require('node:fs');
const os = require('node:os');
const path = require('node:path');
const {chromium} = require('playwright-core');

async function run() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'camo-browser-'));
  const file = path.join(dir,'config.json');
  fs.writeFileSync(file,JSON.stringify({management:{enabled:true,dashboard:true},
    server:{port:0},providers:{mock:{base_url:'http://127.0.0.1:1/v1'}},default_provider:'mock'}));
  const proxy = spawn(process.argv[2],[],{env:{CAMOAI_CONFIG:file,CAMOAI_ADMIN_KEY:'local-fixture'}});
  let browser;
  try {
    const [line] = await once(proxy.stdout,'data');
    const base = line.toString().trim().split(' ').pop();
    assert.match(base,/^http:\/\/127\.0\.0\.1:\d+$/);
    browser = await chromium.launch({channel:process.env.CAMOAI_BROWSER || 'chrome',headless:true});
    const page = await browser.newPage();
    page.setDefaultTimeout(60000);
    const errors = [];
    page.on('pageerror', e => errors.push(e.message));
    await page.route('**/*',route => new URL(route.request().url()).origin === base ? route.continue() : route.abort());
    await page.goto(base+'/dashboard');
    const login = async key => {
      await page.fill('input',key);
      await page.click('form button');
    };
    await login('incorrect');
    await page.getByText('Invalid management key').waitFor();
    assert.equal(await page.isVisible('main'),false);
    await login('local-fixture');
    await page.getByText('No entries on this page.').waitFor();
    await page.getByRole('button',{name:'Live logs'}).click();
    await page.getByText(/Refreshing every/).waitFor();
    const response = await fetch(base+'/unknown-route');
    assert.equal(response.status,404);
    await page.getByRole('cell',{name:'Request failed'}).waitFor();
    assert.equal(await page.locator('section tr:has(td)').count(),1);
    assert.equal(await page.textContent('section').then(text=>text.includes('unknown-route')),false);
    await page.context().setOffline(true);
    await page.getByText(/Failed to fetch/).waitFor();
    await page.context().setOffline(false);
    await page.getByRole('cell',{name:'Request failed'}).waitFor();
    await page.click('#logout');
    assert.equal(await page.isVisible('main'),false);
    assert.equal(await page.inputValue('input'),'');
    assert.equal(await page.textContent('section'),'');
    assert.equal(await page.textContent('#cards'),'');
    assert.equal(await page.evaluate(()=>localStorage.length+sessionStorage.length),0);
    assert.deepEqual(errors,[]);
  } finally {
    if (browser) await browser.close();
    proxy.kill();
    fs.rmSync(file);
    fs.rmdirSync(dir);
  }
}
run().catch(error=>{console.error(error);process.exitCode=1});
