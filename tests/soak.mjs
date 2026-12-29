// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

// node tests/soak.mjs ./build/camoai [seconds=7200] (requires Node 20+, ps and lsof)
import {spawn,execFileSync} from 'node:child_process';
import {once} from 'node:events';
import fs from 'node:fs';
import assert from 'node:assert/strict';
import {setTimeout as sleep} from 'node:timers/promises';
import {createServer} from 'node:http';
import path from 'node:path';
import os from 'node:os';
const duration = Number(process.argv[3] ?? 7200);
assert(Number.isSafeInteger(duration) && duration > 0);
const maskedToken = /^CAMO_(?:[a-f0-9]{24}|[a-f0-9]{12}_[0-9a-f]{3})_$/;
const mock = createServer(async (req,res) => {
  let body = '';
  for await (const chunk of req) body += chunk;
  const content = JSON.parse(body).messages[0].content;
  if (!maskedToken.test(content) || content.includes('@')) return res.writeHead(400).end();
  res.setHeader('content-type','application/json');
  res.end(JSON.stringify({choices:[{message:{role:'assistant',content}}]}));
});
function sample(pid) {
  const read = (command,...args) => execFileSync(command,args,{encoding:'utf8'}).trim();
  const threads = read('ps',process.platform === 'darwin' ? '-M' : '-L','-p',pid).split('\n').length-1;
  const descriptors = read('lsof','-nP','-p',pid,'-Ff').split('\n').filter(line=>/^f\d/.test(line)).length;
  const rssKiB = Number(read('ps','-o','rss=','-p',pid));
  assert(Number.isSafeInteger(threads) && threads > 0, `Invalid thread count: ${threads}`);
  assert(Number.isInteger(descriptors) && descriptors >= 0, `Invalid descriptor count: ${descriptors}`);
  assert(Number.isFinite(rssKiB) && rssKiB > 0, `Invalid RSS reading: ${rssKiB}`);
  return {rssKiB,threads,descriptors};
}
async function run() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(),'camo-soak-'));
  let proxy;
  try {
    mock.listen(0,'127.0.0.1');
    await once(mock,'listening');
    const file = dir+'/config.json';
    fs.writeFileSync(file,JSON.stringify({management:{enabled:true,buffer_size:128},
      discovery:{enabled:true,retention_seconds:60},default_provider:'mock',
      providers:{mock:{base_url:`http://127.0.0.1:${mock.address().port}/v1`}}}));
    proxy = spawn(process.argv[2] ?? './build/camoai',[],{env:{CAMOAI_PORT:'0',CAMOAI_ADMIN_KEY:'fixture',CAMOAI_CONFIG:file,HOME:dir},stdio:['ignore','pipe','inherit']});
    let exitInfo = null;
    proxy.on('exit',(code,signal)=>{exitInfo={code,signal}});
    const [line] = await Promise.race([once(proxy.stdout,'data',{signal:AbortSignal.timeout(60000)}),
      once(proxy,'exit').then(()=>{throw Error('Proxy exited during startup')})]);
    const startupLine = line.toString().split(/\r?\n/,1)[0].trim();
    const match = startupLine.match(/^CamoAI listening on (http:\/\/127\.0\.0\.1:\d+)$/);
    assert(match, `Unexpected proxy startup line: ${startupLine}`);
    const base = match[1];
    async function exchange(content) {
      const response = await fetch(base+'/v1/chat/completions',{method:'POST',signal:AbortSignal.timeout(30000),
        headers:{'Content-Type':'application/json'},body:JSON.stringify({model:'mock',messages:[{role:'user',content}]})});
      assert.equal(response.status,200);
      assert.equal((await response.json()).choices[0].message.content,content);
    }
    const start = performance.now();
    const warmupMs = Math.min(5000, Math.floor(duration*1000/4));
    const sampleIntervalMs = 60000;
    let count = 0, baseline = null, nextSampleAt = null;
    while (performance.now()-start < duration*1000) {
      await Promise.all([0,1,2].map(i => exchange(`case${count}u${i}@example.org`)));
      count += 3;
      const elapsed = performance.now()-start;
      if (elapsed >= warmupMs && (baseline === null || elapsed >= nextSampleAt)) {
        const stats = sample(String(proxy.pid));
        console.log({count,elapsed_ms:Math.round(elapsed),...stats});
        if (baseline === null) {
          baseline = stats;
        } else {
          const rssLimitKiB = baseline.rssKiB + Math.max(16*1024, Math.round(baseline.rssKiB*0.1));
          assert(stats.threads <= baseline.threads+5,`Thread growth exceeded tolerance: ${stats.threads} > ${baseline.threads+5}`);
          assert(stats.descriptors <= baseline.descriptors+16,`Descriptor growth exceeded tolerance: ${stats.descriptors} > ${baseline.descriptors+16}`);
          assert(stats.rssKiB <= rssLimitKiB,`RSS growth exceeded tolerance: ${stats.rssKiB} KiB > ${rssLimitKiB} KiB`);
        }
        nextSampleAt = elapsed + sampleIntervalMs;
        assert(proxy.kill('SIGHUP'),'Failed to send SIGHUP');
        await sleep(250);
        assert.equal(exitInfo,null,`Proxy exited after SIGHUP: ${JSON.stringify(exitInfo)}`);
        await exchange(`sighup${count}probe@example.org`);
        count += 1;
      }
      await sleep(500);
    }
    assert(baseline !== null,'Soak duration was too short to capture a post-warmup baseline');
    console.log('PASS',count);
  } finally {
    proxy?.kill();
    mock.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
}
run().catch(error=>{console.error(error);process.exitCode=1});
