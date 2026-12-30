// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

// Optional real-browser regressions. All requests stay on the test proxy's loopback origin.
import assert from 'node:assert/strict';
import {spawn} from 'node:child_process';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {chromium} from 'playwright-core';

function waitForProxyUrl(proxy, getStderr, timeoutMs) {
  return new Promise((resolve, reject) => {
    let stdout = '';
    let settled = false;
    const finish = (callback, value) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      proxy.stdout.off('data', onData);
      proxy.off('exit', onExit);
      callback(value);
    };
    const fail = message => finish(reject, new Error(`${message}\nproxy stderr:\n${getStderr()}`));
    const onData = chunk => {
      stdout += chunk.toString();
      const newline = stdout.indexOf('\n');
      if (newline === -1) return;
      finish(resolve, stdout.slice(0, newline).trim().split(' ').pop());
    };
    const onError = error => fail(`proxy process failed: ${error.message}`);
    const onExit = (code, signal) => fail(`proxy exited before printing URL (code=${code}, signal=${signal})`);
    const timer = setTimeout(() => fail(`proxy did not print URL within ${timeoutMs}ms`), timeoutMs);
    proxy.stdout.on('data', onData);
    proxy.on('error', onError);
    proxy.on('exit', onExit);
  });
}

async function run() {
  const binary = process.argv[2];
  if (!binary) throw new Error('usage: dashboard_browser.mjs <path-to-camoai>');
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'camo-browser-'));
  const file = path.join(dir,'config.json');
  const stateHome = path.join(dir,'state');
  fs.mkdirSync(stateHome,{recursive:true});
  fs.writeFileSync(file,JSON.stringify({management:{enabled:true,dashboard:true},
    server:{port:0},providers:{mock:{base_url:'http://127.0.0.1:1/v1'}},default_provider:'mock'}));
  const proxy = spawn(binary,[],{env:{...process.env,HOME:dir,XDG_STATE_HOME:stateHome,
    XDG_CONFIG_HOME:path.join(dir,'config'),XDG_DATA_HOME:path.join(dir,'data'),
    CAMOAI_CONFIG:file,CAMOAI_ADMIN_KEY:'local-fixture'}});
  let stderr = '';
  proxy.stderr.on('data', chunk => {stderr = (stderr + chunk.toString()).slice(-65536)});
  let browser;
  try {
    const base = await waitForProxyUrl(proxy, () => stderr, 30000);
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
    await page.getByRole('button',{name:'Local console'}).click();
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
    const stored = await page.evaluate(()=>({local:{...localStorage},session:{...sessionStorage}}));
    const harmlessPreferences = new Set([
      'camoai_view','camoai_theme','camoai_page_size','camoai_idle_minutes',
      'camoai_refresh_ms','camoai_settings_groups','camoai_start_view'
    ]);
    for (const [area, entries] of Object.entries(stored)) {
      for (const [key, value] of Object.entries(entries)) {
        assert.ok(harmlessPreferences.has(key), `unexpected ${area} key ${key}`);
        assert.equal(key.includes('admin') || key.includes('session'), false, `${area} stores session key ${key}`);
        assert.equal(String(value).includes('local-fixture'), false, `${area} stores management key input in ${key}`);
        assert.equal(String(value).includes('incorrect'), false, `${area} stores rejected input in ${key}`);
      }
    }
    assert.equal(stored.session.camoai_admin_key, undefined);
    assert.deepEqual(errors,[]);
  } finally {
    if (browser) await browser.close();
    proxy.kill();
    fs.rmSync(dir,{recursive:true,force:true});
  }
}
run().catch(error=>{console.error(error);process.exitCode=1});
