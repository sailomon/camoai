// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

// node tests/soak.cjs ./build/camoai [seconds=7200] (requires Node 20+, ps and lsof)
const {spawn,execFileSync} = require('node:child_process');
const {once} = require('node:events');
const fs = require('node:fs');
const assert = require('node:assert/strict');
const sleep = require('node:timers/promises').setTimeout;
const duration = Number(process.argv[3] ?? 7200);
assert(Number.isSafeInteger(duration) && duration > 0);
const mock = require('node:http').createServer(async (req,res) => {
  let body = '';
  for await (const chunk of req) body += chunk;
  const content = JSON.parse(body).messages[0].content;
  if (!content.startsWith('CAMO_') || content.includes('@')) return res.writeHead(400).end();
  res.setHeader('content-type','application/json');
  res.end(JSON.stringify({choices:[{message:{role:'assistant',content}}]}));
});
function sample(pid) {
  const read = (command,...args) => execFileSync(command,args,{encoding:'utf8'}).trim();
  const threads = read('ps',process.platform === 'darwin' ? '-M' : '-L','-p',pid).split('\n').length-1;
  const descriptors = read('lsof','-nP','-p',pid,'-Ff').split('\n').filter(line=>/^f\d/.test(line)).length;
  return {rssKiB:Number(read('ps','-o','rss=','-p',pid)),threads,descriptors};
}
async function run() {
  const dir = fs.mkdtempSync(require('node:path').join(require('node:os').tmpdir(),'camo-soak-'));
  let proxy;
  try {
    mock.listen(0,'127.0.0.1');
    await once(mock,'listening');
    const file = dir+'/config.json';
    fs.writeFileSync(file,JSON.stringify({management:{enabled:true,buffer_size:128},
      discovery:{enabled:true,retention_seconds:60},default_provider:'mock',
      providers:{mock:{base_url:`http://127.0.0.1:${mock.address().port}/v1`}}}));
    proxy = spawn(process.argv[2] ?? './build/camoai',[],{env:{CAMOAI_PORT:'0',CAMOAI_ADMIN_KEY:'fixture',CAMOAI_CONFIG:file},stdio:['ignore','pipe','inherit']});
    const [line] = await Promise.race([once(proxy.stdout,'data',{signal:AbortSignal.timeout(60000)}),
      once(proxy,'exit').then(()=>{throw Error('Proxy exited during startup')})]);
    const base = line.toString().trim().split(' ').pop();
    const start = performance.now();
    let count = 0, tick = 0, baseline;
    while (performance.now()-start < duration*1000) {
      await Promise.all([0,1,2].map(async i => {
        const content = `case${count}u${i}@example.org`;
        const response = await fetch(base+'/v1/chat/completions',{method:'POST',signal:AbortSignal.timeout(30000),
          headers:{'Content-Type':'application/json'},body:JSON.stringify({model:'mock',messages:[{role:'user',content}]})});
        assert.equal(response.status,200);
        assert.equal((await response.json()).choices[0].message.content,content);
      }));
      count += 3;
      if (performance.now()-start >= tick) {
        const stats = sample(String(proxy.pid));
        console.log({count,...stats});
        baseline ??= stats;
        assert(stats.threads <= baseline.threads+5 && stats.descriptors <= baseline.descriptors+16,'Resource growth exceeded tolerance');
        tick += 60000;
        assert(proxy.kill('SIGHUP'));
      }
      await sleep(500);
    }
    console.log('PASS',count);
  } finally {
    proxy?.kill();
    mock.close();
    fs.rmSync(dir,{recursive:true,force:true});
  }
}
run().catch(error=>{console.error(error);process.exitCode=1});
