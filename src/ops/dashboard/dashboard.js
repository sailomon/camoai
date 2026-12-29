'use strict';
const $=s=>document.querySelector(s), tabs=[...document.querySelectorAll('nav button')], panel=$('section');
const TABS=[
 {name:'Audit',path:'/audit',renderer:'events',list:true,modeFilter:true,wouldFilter:true},
 {name:'Detections',path:null,renderer:'categories'},
 {name:'Live logs',path:'/logs',renderer:'logs',list:true,modeFilter:true,refresh:true},
 {name:'Metrics',path:'/metrics',renderer:'raw'},
 {name:'Discovery',path:'/discovery/findings',renderer:'findings',list:true},
 {name:'Recommendations',path:'/discovery/recommendations',renderer:'recommendations'},
 {name:'Inspector',path:null,renderer:'inspector'},
 {name:'Config',path:'/config',renderer:'config'}
];
const store={get(){try{return sessionStorage.getItem('camoai_admin_key')||''}catch(e){return''}},set(v){try{sessionStorage.setItem('camoai_admin_key',v)}catch(e){}},remove(){try{sessionStorage.removeItem('camoai_admin_key')}catch(e){}}};
let key=store.get(), tab=0, generation=0;
const PAGE_OPTIONS=[10,25,50,100,250];
let page=0, pageSize=25, eventMode='', wouldDecision='';
const filterState={}, metaField={}, metaQuery={}; let lastData=null;
try{const saved=Number(localStorage.getItem('camoai_page_size'));if(PAGE_OPTIONS.includes(saved))pageSize=saved}catch(e){}
function resetPaging(){page=0}
const IDLE_MS=15*60*1000; let deadline=0, idleTimer=0, statsTimer=0, refreshTimer=0, refreshMs=2000;
const REFRESH_OPTIONS=[0,1000,2000,5000,10000,30000];
try{const saved=Number(localStorage.getItem('camoai_refresh_ms'));if(REFRESH_OPTIONS.includes(saved))refreshMs=saved}catch(e){}
function touch(){if(key)deadline=Date.now()+IDLE_MS}
function stopStats(){if(statsTimer)clearInterval(statsTimer);statsTimer=0}
function startStats(){stopStats();if(!key||!refreshMs)return;
 statsTimer=setInterval(async()=>{if(!key)return;try{const stats=await api('/stats');if(key){renderCards(stats);const current=TABS[tab];if(current.renderer!=='inspector')$('#status').textContent=statusLabel(stats,current.refresh?refreshLabel():'')}}catch(e){}},refreshMs)}
function stopIdle(){if(idleTimer)clearInterval(idleTimer);if(refreshTimer)clearTimeout(refreshTimer);refreshTimer=0;stopStats();idleTimer=0;$('#idle').hidden=true}
function refreshLabel(){return refreshMs?'Refreshing every '+(refreshMs/1000)+' s':'Auto-refresh off'}
function formatUptime(seconds){if(typeof seconds!=='number'||!Number.isFinite(seconds)||seconds<0)return 'brak danych';const total=Math.floor(seconds);const d=Math.floor(total/86400),h=Math.floor(total%86400/3600),m=Math.floor(total%3600/60),s=total%60;const parts=[];if(d)parts.push(d+'d');if(d||h)parts.push(h+'h');if(d||h||m)parts.push(m+'m');parts.push(s+'s');return parts.join(' ')}
function statusLabel(stats,extra){const uptime=formatUptime(stats&&stats.uptime_seconds);return 'Updated '+new Date().toLocaleTimeString()+' · '+(uptime==='brak danych'?uptime:'Up '+uptime)+(extra?' · '+extra:'')}
function startIdle(){deadline=Date.now()+IDLE_MS;$('#idle').hidden=false;$('#idle').textContent='Session expires in 15:00';if(idleTimer)return;
 idleTimer=setInterval(()=>{const left=deadline-Date.now();if(left<=0){disconnect('Signed out after 15 minutes of inactivity');return}
 const s=Math.ceil(left/1000);$('#idle').textContent='Session expires in '+String(Math.floor(s/60)).padStart(2,'0')+':'+String(s%60).padStart(2,'0')},250);
 startStats()}
if(typeof addEventListener==='function')for(const ev of ['pointerdown','pointermove','keydown','wheel','touchstart'])addEventListener(ev,touch,{passive:true});
function node(parent,tag,text){const n=document.createElement(tag); n.textContent=text; parent.append(n); return n}
const PROVIDER_ICONS={
 openai:'<svg viewBox="0 0 24 24" aria-hidden="true"><path fill="#10a37f" d="M22.28 9.82a5.98 5.98 0 0 0-.52-4.91 6.05 6.05 0 0 0-6.51-2.9A6.07 6.07 0 0 0 4.98 4.18a5.98 5.98 0 0 0-4 2.9 6.05 6.05 0 0 0 .75 7.1 5.98 5.98 0 0 0 .51 4.91 6.05 6.05 0 0 0 6.51 2.9A5.98 5.98 0 0 0 13.26 24a6.06 6.06 0 0 0 5.77-4.21 5.99 5.99 0 0 0 4-2.9 6.06 6.06 0 0 0-.75-7.07Zm-9.02 12.61a4.48 4.48 0 0 1-2.88-1.04l.14-.08 4.78-2.76a.79.79 0 0 0 .39-.68V11.1l2.02 1.17a.07.07 0 0 1 .04.05v5.58a4.5 4.5 0 0 1-4.49 4.49Zm-9.66-4.13a4.47 4.47 0 0 1-.53-3.01l.14.09 4.78 2.75a.77.77 0 0 0 .78 0l5.84-3.37v2.34a.08.08 0 0 1-.03.06L9.74 19.95a4.5 4.5 0 0 1-6.14-1.65ZM2.34 7.9a4.49 4.49 0 0 1 2.37-1.98V11.6a.77.77 0 0 0 .39.68l5.81 3.35-2.02 1.17a.08.08 0 0 1-.07 0l-4.83-2.79a4.5 4.5 0 0 1-1.65-6.12Zm16.6 3.85-5.84-3.37 2.02-1.16a.08.08 0 0 1 .07 0l4.83 2.79a4.49 4.49 0 0 1-.68 8.1v-5.68a.79.79 0 0 0-.4-.67Zm2.01-3.02-.14-.09-4.77-2.78a.78.78 0 0 0-.79 0L9.41 9.23V6.9a.07.07 0 0 1 .03-.06l4.83-2.79a4.5 4.5 0 0 1 6.68 4.66ZM8.31 12.86l-2.02-1.16a.08.08 0 0 1-.04-.06V6.07a4.5 4.5 0 0 1 7.38-3.45l-.14.08L8.7 5.46a.79.79 0 0 0-.4.68Zm1.1-2.37 2.6-1.5 2.6 1.5v3l-2.6 1.5-2.6-1.5Z"/></svg>',
 claude:'<svg viewBox="0 0 24 24" aria-hidden="true"><g fill="none" stroke="#d97757" stroke-width="2.4" stroke-linecap="round"><path d="M12 2.5v19"/><path d="M2.5 12h19"/><path d="M5.3 5.3l13.4 13.4"/><path d="M18.7 5.3 5.3 18.7"/><path d="M8.1 3.3l7.8 17.4"/><path d="M3.3 8.1l17.4 7.8"/><path d="M20.7 8.1 3.3 15.9"/><path d="M15.9 3.3 8.1 20.7"/></g></svg>',
 gemini:'<svg viewBox="0 0 24 24" aria-hidden="true"><defs><linearGradient id="camoai-gemini" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#4285f4"/><stop offset=".5" stop-color="#9b72cb"/><stop offset="1" stop-color="#d96570"/></linearGradient></defs><path fill="url(#camoai-gemini)" d="M12 1.8c.9 5.5 4.7 9.3 10.2 10.2-5.5.9-9.3 4.7-10.2 10.2C11.1 16.7 7.3 12.9 1.8 12 7.3 11.1 11.1 7.3 12 1.8Z"/></svg>'
};
function providerKind(name){const n=String(name||'').toLowerCase();
 if(!n)return '';
 if(n.includes('claude')||n.includes('anthropic'))return 'claude';
 if(n.includes('gemini')||n.includes('google'))return 'gemini';
 if(n.includes('openai')||n.includes('chatgpt'))return 'openai';
 return '';
}
function providerCell(td,name){const kind=providerKind(name);
 if(!kind){td.textContent=name||'';return}
 td.className='provider-cell';
 const span=document.createElement('span');span.className='provider-icon';span.title=name;
 if(typeof span.setAttribute==='function'){span.setAttribute('role','img');span.setAttribute('aria-label',name)}
 span.innerHTML=PROVIDER_ICONS[kind];td.append(span);
}
function disconnect(message){generation++; key=''; store.remove(); stopIdle(); resetPaging(); for(const k in filterState)delete filterState[k]; lastData=null; $('main').hidden=true; $('form').hidden=false; $('#logout').hidden=true; panel.replaceChildren(); $('#cards').replaceChildren(); $('#status').textContent=message}
async function api(path,method='GET',body){
 const options={method,headers:{Authorization:'Bearer '+key},cache:'no-store',redirect:'error',credentials:'omit'};
 if(body!==undefined){options.headers['Content-Type']='application/json';options.body=JSON.stringify(body)}
 const r=await fetch(path,options);
 if(!r.ok)throw Error(r.status===401?'Invalid management key':`HTTP ${r.status} · Check whether this feature is enabled`);
 return path==='/metrics'?r.text():r.json();
}
const CARD_LABELS=[
 ['completed','Requests','#2f9e44',true],
 ['blocked','Blocked','#d9480f',true],
 ['masked_secrets','Secrets masked','#0b7285',true],
 ['input_tokens','Tokens in','#1971c2',true],
 ['output_tokens','Tokens out','#7048e8',true],
 ['active','Active','#f08c00',false],
 ['active_streams','Streams','#1098ad',false],
 ['failed','Failed','#c92a2a',true]
];
const MAX_WINDOW_MS=60*60*1000, history={}, previous={}; let lastSample=0, lastStats=null;
const WINDOW_OPTIONS=[30000,60000,120000,300000,900000,1800000,3600000];
let windowMs=300000;
try{const saved=Number(localStorage.getItem('camoai_chart_window'));if(WINDOW_OPTIONS.includes(saved))windowMs=saved}catch(e){}
const LATENCY_DEFS=[{key:'latency_p50',label:'p50',color:'#2f9e44'},{key:'latency_p95',label:'p95',color:'#f08c00'},{key:'latency_p99',label:'p99',color:'#c92a2a'}];
const STATUS_DEFS=[{key:'status_100',label:'1xx',color:'#7048e8'},{key:'status_200',label:'2xx',color:'#2f9e44'},{key:'status_300',label:'3xx',color:'#1971c2'},{key:'status_400',label:'4xx',color:'#e67700'},{key:'status_500',label:'5xx',color:'#c92a2a'}];
function statusCodeCounts(sc){
 if(!sc||typeof sc!=='object')return [];
 return Object.entries(sc).map(([code,count])=>[String(code),Number(count)||0])
  .filter(([code,count])=>/^\d{3}$/.test(code)&&count>0)
  .sort((a,b)=>Number(a[0])-Number(b[0]));
}
function statusClassTotals(sc){
 const totals={100:0,200:0,300:0,400:0,500:0};
 for(const [code,count] of statusCodeCounts(sc)){
  const cls=Math.floor(Number(code)/100)*100;
  if(cls in totals)totals[cls]+=count;
 }
 return totals;
}
function statusColor(code){
 const cls=Math.floor(Number(code)/100)*100;
 const def=STATUS_DEFS.find(d=>d.label===cls+'xx');
 return def?def.color:'#496d67';
}
function svgNode(tag,attrs){const n=document.createElementNS('http://www.w3.org/2000/svg',tag);for(const [k,v] of Object.entries(attrs||{}))n.setAttribute(k,v);return n}
// Compact counter formatter: uses a comma decimal separator, keeps at most
// three fractional digits after scaling by k/M/B/T/P/E, and promotes to the
// next unit when rounding reaches 1000 of the current unit. Values just below
// that boundary can show as e.g. "999,999k" instead of "1M".
function fmt(v){if(!Number.isFinite(v))return '0';const sign=v<0?'-':'',abs=Math.abs(v);if(abs<1000)return sign+(abs>=100?String(Math.round(abs)):String(Number(abs.toFixed(2))).replace('.',','));const units=['k','M','B','T','P','E'];let unit=-1,n=abs;while(n>=1000&&unit<units.length-1){n/=1000;unit++}let s=n.toFixed(3);if(Number(s)>=1000&&unit<units.length-1){n/=1000;unit++;s=n.toFixed(3)}s=s.replace(/0+$/,'').replace(/\.$/,'').replace('.',',');return sign+s+units[unit]}
function fmtPct(v){if(!Number.isFinite(v))return '0%';const r=Math.round(v*10)/10;return (r>0?'+':'')+r+'%'}
function windowLabel(){return windowMs>=60000?(windowMs/60000)+' min':(windowMs/1000)+' s'}
function visibleSeries(k,now=Date.now()){return (history[k]||[]).filter(p=>p.t>=now-windowMs)}
function sample(stats){
 const now=Date.now();
 if(lastSample&&now-lastSample<300)return;
 const dt=lastSample?(now-lastSample)/1000:0;
 const first=!lastSample;
 lastSample=now;
 for(const [k,,,cumulative] of CARD_LABELS){
  if(!(k in stats))continue;
  const value=Number(stats[k])||0;
  let sampleValue=value;
  if(cumulative){
   sampleValue=(!first&&k in previous&&dt>0)?Math.max(0,value-previous[k])/dt:0;
  }
  previous[k]=value;
  const series=history[k]||(history[k]=[]);
  series.push({t:now,v:sampleValue});
  while(series.length&&series[0].t<now-MAX_WINDOW_MS-60000)series.shift();
  if(k==='completed'){
   const qps=history.qps||(history.qps=[]);
   qps.push({t:now,v:sampleValue});
   while(qps.length&&qps[0].t<now-MAX_WINDOW_MS-60000)qps.shift();
  }
 }
 if('token_baseline_tokens' in stats){
  const base=Number(stats.token_baseline_tokens)||0, sent=Number(stats.token_sent_tokens)||0;
  const prevBase=previous.token_baseline_tokens, prevSent=previous.token_sent_tokens;
  let impact=Number(stats.token_impact_pct)||0;
  if(prevBase!==undefined)impact=base>prevBase?((sent-prevSent)-(base-prevBase))/(base-prevBase)*100:null;
  previous.token_baseline_tokens=base; previous.token_sent_tokens=sent;
  if(impact!==null&&Number.isFinite(impact)){
   const series=history.token_impact||(history.token_impact=[]);
   series.push({t:now,v:impact});
   while(series.length&&series[0].t<now-MAX_WINDOW_MS-60000)series.shift();
  }
 }
 const lat=stats.latency_ms;
 if(lat&&typeof lat==='object'){
  for(const d of LATENCY_DEFS){
   const series=history[d.key]||(history[d.key]=[]);
   series.push({t:now,v:Number(lat[d.label])||0});
   while(series.length&&series[0].t<now-MAX_WINDOW_MS-60000)series.shift();
  }
 }
 const sc=stats.status_codes;
 if(sc&&typeof sc==='object'){
  const buckets=statusClassTotals(sc);
  for(const c of [100,200,300,400,500]){
   const key='status_'+c,value=buckets[c],prev=previous[key];
   const rate=(prev!==undefined&&dt>0)?Math.max(0,value-prev)/dt:0;
   previous[key]=value;
   const series=history[key]||(history[key]=[]);
   series.push({t:now,v:rate});
   while(series.length&&series[0].t<now-MAX_WINDOW_MS-60000)series.shift();
  }
 }
}
function buildCharts(svg,groups,W,H){
 const padX=4,padY=6,now=Date.now(),start=now-windowMs,span=Math.max(1,windowMs);
 let maxRaw=0,minRaw=0;
 for(const g of groups)for(const p of g.series){if(p.v>maxRaw)maxRaw=p.v;if(p.v<minRaw)minRaw=p.v}
 const max=maxRaw>0?maxRaw*1.1:0, min=minRaw<0?minRaw*1.1:0;
 const spanY=(max-min)||1;
 const yOf=value=>H-padY-((value-min)/spanY)*(H-2*padY);
 const zeroY=yOf(0);
 const out=groups.map(g=>{
  const series=g.series;
  if(!series.length)return {label:g.label,color:g.color,pts:[]};
  const list=series.length===1?[series[0],series[0]]:series;
  const pts=list.map(p=>({t:p.t,v:p.v,x:padX+Math.max(0,Math.min(1,(p.t-start)/span))*(W-2*padX),y:yOf(p.v)}));
  const coords=pts.map(p=>p.x.toFixed(1)+','+p.y.toFixed(1)).join(' ');
  svg.append(svgNode('polygon',{points:`${pts[0].x.toFixed(1)},${zeroY.toFixed(1)} ${coords} ${pts[pts.length-1].x.toFixed(1)},${zeroY.toFixed(1)}`,fill:g.color,opacity:groups.length>1?'0.07':'0.16'}));
  svg.append(svgNode('polyline',{points:coords,fill:'none',stroke:g.color,'stroke-width':'2','stroke-linejoin':'round','stroke-linecap':'round','vector-effect':'non-scaling-stroke'}));
  if(series.length===1)svg.append(svgNode('circle',{cx:pts[0].x,cy:pts[0].y,r:'3.5',fill:g.color}));
  return {label:g.label,color:g.color,pts:series.length===1?[pts[0]]:pts};
 });
 return {groups:out,maxRaw,minRaw,zeroY};
}
function sparkline(k,groups){
 const W=120,H=34;
 const svg=svgNode('svg',{viewBox:`0 0 ${W} ${H}`,preserveAspectRatio:'none',class:'spark',role:'button',tabindex:'0',title:'Click to enlarge'});
 buildCharts(svg,groups,W,H);
 svg.onclick=()=>openChart(k);
 svg.onkeydown=e=>{if(e.key==='Enter'||e.key===' '){e.preventDefault();openChart(k)}};
 return svg;
}
let modal=null;
function closeChart(){if(!modal)return;modal.remove();modal=null;document.removeEventListener('keydown',modalKey)}
function modalKey(e){if(e.key==='Escape')closeChart()}
function openChart(k){
 closeChart();
 let titleText,groups;
 if(k==='latency'){
  titleText='Request latency (ms)';
  groups=LATENCY_DEFS.map(d=>({label:d.label,color:d.color,unit:' ms',series:visibleSeries(d.key)}));
 }else if(k==='qps'){
  titleText='QPS (requests/s)';
  groups=[{label:'QPS',color:'#0b7285',unit:' req/s',series:visibleSeries('qps')}];
 }else if(k==='token_impact'){
  titleText='Token impact (%) · sent vs baseline estimate';
  groups=[{label:'Impact',color:'#d9480f',unit:'%',series:visibleSeries('token_impact')}];
 }else if(k==='status_classes'){
  titleText='HTTP status classes (responses/s)';
  groups=STATUS_DEFS.map(d=>({label:d.label,color:d.color,unit:' /s',series:visibleSeries(d.key)}));
 }else{
  const def=CARD_LABELS.find(c=>c[0]===k);if(!def)return;
  titleText=def[1];
  groups=[{label:def[1],color:def[2],unit:def[3]?'/s':'',series:visibleSeries(k)}];
 }
 const overlay=document.createElement('div');overlay.className='chart-modal';
 overlay.onclick=e=>{if(e.target===overlay)closeChart()};
 const box=document.createElement('div');box.className='chart-box';
 const head=document.createElement('div');head.className='chart-head';
 const title=document.createElement('strong');title.textContent=titleText;
 const readout=document.createElement('span');readout.className='chart-readout';readout.textContent='Move the cursor over the chart';
 const close=document.createElement('button');close.textContent='Close';close.onclick=closeChart;
 head.append(title,readout,close);
 const stage=document.createElement('div');stage.className='chart-stage';
 const W=800,H=320;
 const svg=svgNode('svg',{viewBox:`0 0 ${W} ${H}`,preserveAspectRatio:'none',class:'chart-big'});
 stage.append(svg);
 const foot=document.createElement('div');foot.className='chart-foot';
 const left=document.createElement('span'),right=document.createElement('span');
 foot.append(left,right);
 box.append(head,stage,foot);overlay.append(box);document.body.append(overlay);modal=overlay;
 document.addEventListener('keydown',modalKey);
 const info=buildCharts(svg,groups,W,H);
 const format=(value,u)=>u==='%'?fmtPct(value):fmt(value);
 if(info.minRaw<0)svg.append(svgNode('line',{x1:0,x2:W,y1:info.zeroY.toFixed(1),y2:info.zeroY.toFixed(1),stroke:'#b7c9c4','stroke-width':'1','stroke-dasharray':'3 4','vector-effect':'non-scaling-stroke'}));
 const cross=svgNode('line',{y1:0,y2:H,stroke:'#11594f','stroke-width':'1','stroke-dasharray':'4 3',opacity:'0.7','vector-effect':'non-scaling-stroke',display:'none'});
 svg.append(cross);
 const dots=info.groups.map(g=>{
  const dot=svgNode('circle',{r:'4.5',fill:g.color,stroke:'white','stroke-width':'1.5',display:'none'});
  svg.append(dot);return dot;
 });
 const total=Math.max(0,...groups.map(g=>g.series.length));
 const unit=groups[0].unit||'';
 left.textContent='Window: '+windowLabel()+' · '+total+' sample'+(total===1?'':'s');
 right.textContent=groups.length>1?'':'Peak: '+format(info.maxRaw,unit)+unit;
 if(groups.length>1)right.textContent=groups.map(g=>g.label).join(' / ')+' · last 60 s';
 if(!total)readout.textContent='No samples in this window';
 svg.onpointermove=e=>{
  let ref=null;
  for(const g of info.groups)if(g.pts.length&&(!ref||g.pts.length>ref.pts.length))ref=g;
  if(!ref)return;
  const rect=svg.getBoundingClientRect();if(!rect.width)return;
  const x=(e.clientX-rect.left)/rect.width*W;
  let best=ref.pts[0];
  for(const p of ref.pts)if(Math.abs(p.x-x)<Math.abs(best.x-x))best=p;
  cross.setAttribute('x1',best.x);cross.setAttribute('x2',best.x);cross.removeAttribute('display');
  const parts=[];
  info.groups.forEach((g,i)=>{
   if(!g.pts.length)return;
   let near=g.pts[0];
   for(const p of g.pts)if(Math.abs(p.x-best.x)<Math.abs(near.x-best.x))near=p;
   dots[i].setAttribute('cx',near.x);dots[i].setAttribute('cy',near.y);dots[i].removeAttribute('display');
   parts.push((groups.length>1?g.label+': ':'')+format(near.v,groups[i].unit)+groups[i].unit);
  });
  readout.textContent=parts.join(' · ')+' · '+new Date(best.t).toLocaleTimeString();
 };
 svg.onpointerleave=()=>{cross.setAttribute('display','none');dots.forEach(d=>d.setAttribute('display','none'));readout.textContent='Move the cursor over the chart'};
}
const categorySort={key:'value',dir:'desc'};
function renderCards(stats){stats=stats||{};lastStats=stats;const cards=$('#cards');cards.replaceChildren();sample(stats);
 for(const [k,label,color,cumulative] of CARD_LABELS){if(!(k in stats))continue;
  const article=node(cards,'article','');article.className='card';
  node(article,'small',label);
  const raw=(k==='input_tokens'||k==='output_tokens')&&!stats.token_reports?'n/a':stats[k];
  node(article,'strong',typeof raw==='number'?fmt(raw):(raw??'n/a'));
  const series=visibleSeries(k);
  if(series.length){article.append(sparkline(k,[{series,color,label}]));
   const last=series[series.length-1].v;
   const hint=node(article,'span','');
   hint.className='hint';
   hint.textContent=cumulative?'+'+fmt(last)+' /s':fmt(last);
  } else {const placeholder=node(article,'div','');placeholder.className='spark-empty'}
  if(k==='completed'){
   const q=visibleSeries('qps');
   const qcard=node(cards,'article','');qcard.className='card';
   node(qcard,'small','QPS');
   const latest=q.length?q[q.length-1].v:0;
   node(qcard,'strong',fmt(latest));
   if(q.length){
    qcard.append(sparkline('qps',[{series:q,color:'#0b7285',label:'QPS'}]));
    const hint=node(qcard,'span','');hint.className='hint';
    hint.textContent='requests/s';
   } else {const placeholder=node(qcard,'div','');placeholder.className='spark-empty'}
  }
 }
 if('token_impact_pct' in stats){
  const article=node(cards,'article','');article.className='card';
  node(article,'small','Token impact (sent vs baseline)');
  node(article,'strong',fmtPct(Number(stats.token_impact_pct)||0));
  const series=visibleSeries('token_impact');
  if(series.length){article.append(sparkline('token_impact',[{series,color:'#d9480f',label:'Token impact'}]));
   const hint=node(article,'span','');hint.className='hint';
   hint.textContent=fmtPct(series[series.length-1].v)+' · est. tokens '+fmt(Number(stats.token_sent_tokens)||0)+' / '+fmt(Number(stats.token_baseline_tokens)||0);
  } else {const placeholder=node(article,'div','');placeholder.className='spark-empty'}
 }
 if(stats.shadow&&typeof stats.shadow==='object'){
  const s=stats.shadow,total=(s.would_masked||0)+(s.would_redacted||0)+(s.would_blocked||0)+(s.would_routed||0);
  const article=node(cards,'article','');article.className='card shadow-card';
  node(article,'small','Shadow mode (would-actions)');
  node(article,'strong',fmt(total));
  const hint=node(article,'span','');hint.className='hint';
  hint.textContent='act '+fmt(s.would_act||0)+' · block '+fmt(s.would_blocked||0)+' · route '+fmt(s.would_routed||0)+' · redact '+fmt(s.would_redacted||0)+' · mask '+fmt(s.would_masked||0)+((s.errors||0)?' · errors '+fmt(s.errors):'');
 }
 const latencyGroups=LATENCY_DEFS.map(d=>({key:d.key,label:d.label,color:d.color,series:visibleSeries(d.key)}));
 if(latencyGroups.some(g=>g.series.length)){
  const article=node(cards,'article','');article.className='card latency-card';
  node(article,'small','Request latency (ms)');
  const p95=latencyGroups[1].series;
  node(article,'strong',p95.length?fmt(p95[p95.length-1].v)+' ms':'n/a');
  const legend=node(article,'div','');legend.className='legend';
  for(const g of latencyGroups){
   const item=node(legend,'span','');
   const dot=node(item,'i','');dot.className='legend-dot';dot.style.background=g.color;
   item.append(g.label+(g.series.length?' '+fmt(g.series[g.series.length-1].v):' n/a'));
  }
  article.append(legend);
  article.append(sparkline('latency',latencyGroups));
  const hint=node(article,'span','');hint.className='hint';hint.textContent='p50 / p95 / p99';
 } else if('latency_ms' in stats){
  const article=node(cards,'article','');article.className='card latency-card';
  node(article,'small','Request latency (ms)');node(article,'strong','n/a');
  const placeholder=node(article,'div','');placeholder.className='spark-empty';
 }
 if(stats.status_codes&&typeof stats.status_codes==='object'){
  const groups=STATUS_DEFS.map(d=>({key:d.key,label:d.label,color:d.color,series:visibleSeries(d.key)}));
  const totals=statusClassTotals(stats.status_codes);
  const totalAll=Object.values(totals).reduce((sum,v)=>sum+v,0);
  const latest=groups.reduce((sum,g)=>sum+(g.series.length?g.series[g.series.length-1].v:0),0);
  const article=node(cards,'article','');article.className='card status-card';
  node(article,'small','HTTP status classes');
  node(article,'strong',fmt(totalAll));
  const legend=node(article,'div','');legend.className='legend';
  for(const g of groups){
   const item=node(legend,'span','');
   const dot=node(item,'i','');dot.className='legend-dot';dot.style.background=g.color;
   item.append(g.label+' '+fmt(totals[Number(g.label[0])*100]));
  }
  article.append(legend);
  article.append(sparkline('status_classes',groups));
  const hint=node(article,'span','');hint.className='hint';
  hint.textContent='since start · '+(groups.some(g=>g.series.length)?fmt(latest)+' /s now':'no rate yet')+' · sparkline responses/s';
  const codes=statusCodeCounts(stats.status_codes);
  if(codes.length){
   const codeArticle=node(cards,'article','');codeArticle.className='card status-codes-card';
   node(codeArticle,'small','HTTP status codes');
   node(codeArticle,'strong',fmt(totalAll));
   const bars=node(codeArticle,'div','');bars.className='code-bars';
   const max=Math.max(...codes.map(([,count])=>count));
   const codesTotal=codes.reduce((sum,[,count])=>sum+count,0)||1;
   for(const [code,count] of codes){
    const row=node(bars,'div','');row.className='code-row';
    const label=node(row,'span',code);label.className='code-label';
    const track=node(row,'div','');track.className='code-track';
    const fill=node(track,'div','');fill.className='code-fill';
    if(fill.style){fill.style.width=(count/(max||1)*100).toFixed(1)+'%';fill.style.background=statusColor(code)}
    const value=node(row,'span',fmt(count));value.className='code-count';
    const share=node(row,'span',String(Number((count/codesTotal*100).toFixed(1)))+'%');share.className='code-share';
   }
   const codeHint=node(codeArticle,'span','');codeHint.className='hint';codeHint.textContent='occurrences since start';
   codeArticle.append(bars);
   codeArticle.append(codeHint);
  }
 }
}
const PAGER_ICONS={
 first:'<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M6 5v14M17 6l-7 6 7 6"/></svg>',
 prev:'<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M15 6l-6 6 6 6"/></svg>',
 next:'<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M9 6l6 6-6 6"/></svg>'
};
function normalizePageInput(raw,total){
 const n=Number(String(raw).trim());
 if(!Number.isInteger(n)||n<1||n>total)return null;
 return n-1;
}
function viewFilters(){return filterState[tab]||(filterState[tab]={})}
function filterValues(field){return viewFilters()[field]||[]}
function toggleFilter(field,value,on){
 const f=viewFilters(),v=String(value),list=f[field]||(f[field]=[]),idx=list.indexOf(v);
 if(on){if(idx<0)list.push(v)}else if(idx>=0)list.splice(idx,1);
 if(!list.length)delete f[field];
}
function lookupValue(value,path){
 let current=value;
 for(const part of String(path).split('.')){
  if(current===null||typeof current!=='object')return undefined;
  current=current[part];
 }
 return current;
}
function facetList(field,facets){
 const out=new Set();
 for(const v of (facets&&Array.isArray(facets[field])?facets[field]:[]))out.add(String(v));
 for(const v of filterValues(field))out.add(String(v));
 return [...out].sort((a,b)=>a.localeCompare(b));
}
function rerender(){if(lastData!==null)show(lastData,generation)}
function renderChecklist(list,field,options){
 for(const value of options.slice(0,200)){
  const row=node(list,'label','');row.className='filter-option';
  const cb=document.createElement('input');cb.type='checkbox';cb.checked=filterValues(field).includes(value);
  cb.onchange=()=>{toggleFilter(field,value,cb.checked);resetPaging();refresh()};
  const text=node(row,'span',value);text.className='filter-value';
  row.append(cb,text);
 }
}
function filterMenu(parent,field,label,facets){
 const selected=filterValues(field);
 const details=node(parent,'details','');details.className='filter-menu';
 const summary=node(details,'summary',selected.length?'Filter ('+selected.length+')':'Filter');
 summary.title='Filter '+label+' by value';
 if(typeof summary.setAttribute==='function')summary.setAttribute('aria-label','Filter '+label+' by value');
 const list=node(details,'div','');list.className='filter-list';
 const options=facetList(field,facets);
 if(!options.length){node(list,'small','No values');return}
 renderChecklist(list,field,options);
}
function renderFilterBar(container,facets){
 const active=Object.entries(viewFilters()).filter(([,v])=>Array.isArray(v)&&v.length);
 const bar=node(container,'div','');bar.className='filter-bar';
 if(active.length){
  const chips=node(bar,'div','');chips.className='filter-chips';
  node(chips,'small','Active filters');
  for(const [field,values] of active)for(const value of values){
   const chip=node(chips,'span','');chip.className='filter-chip';
   node(chip,'span',field+' = '+value);
   const remove=node(chip,'button','×');remove.className='chip-remove';remove.title='Remove filter';
   if(typeof remove.setAttribute==='function')remove.setAttribute('aria-label','Remove '+field+' filter '+value);
   remove.onclick=()=>{toggleFilter(field,value,false);resetPaging();refresh()};
  }
  const clear=node(chips,'button','Clear filters');clear.className='clear-filters';
  clear.onclick=()=>{filterState[tab]={};resetPaging();refresh()};
 }
 const meta=node(bar,'div','');meta.className='meta-filter';
 node(meta,'small','Metadata filter');
 const fields=Object.keys(facets||{}).filter(f=>f!=='timestamp'&&f!=='first_seen').sort();
 const select=document.createElement('select');select.className='meta-field';
 if(typeof select.setAttribute==='function')select.setAttribute('aria-label','Metadata filter field');
 const placeholder=document.createElement('option');placeholder.value='';placeholder.textContent='Choose field…';select.append(placeholder);
 if(metaField[tab]&&!fields.includes(metaField[tab]))metaField[tab]='';
 for(const f of fields){const opt=document.createElement('option');opt.value=f;opt.textContent=f;select.append(opt)}
 select.value=metaField[tab]||'';
 select.onchange=()=>{metaField[tab]=select.value;rerender()};
 meta.append(select);
 const field=metaField[tab];
 if(!field)return;
 const box=node(meta,'div','');box.className='meta-values';
 const search=document.createElement('input');search.type='search';search.className='filter-search';search.placeholder='Search values…';search.value=metaQuery[tab]||'';
 if(typeof search.setAttribute==='function')search.setAttribute('aria-label','Search metadata values');
 const addWrap=node(box,'span','');addWrap.className='meta-add';
 const addInput=document.createElement('input');addInput.type='text';addInput.className='meta-custom';addInput.placeholder='Add value';
 if(typeof addInput.setAttribute==='function')addInput.setAttribute('aria-label','Add metadata value');
 const addBtn=node(addWrap,'button','Add');addBtn.className='meta-add-btn';
 const addValue=()=>{const value=addInput.value.trim();if(!value)return;toggleFilter(field,value,true);resetPaging();refresh()};
 addBtn.onclick=addValue;
 addInput.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();addValue()}};
 box.append(search,addWrap);
 const list=node(box,'div','');list.className='filter-list';
 const options=facetList(field,facets),rows=[];
 for(const value of options.slice(0,200)){
  const row=node(list,'label','');row.className='filter-option';row._value=value;
  const cb=document.createElement('input');cb.type='checkbox';cb.checked=filterValues(field).includes(value);
  cb.onchange=()=>{toggleFilter(field,value,cb.checked);resetPaging();refresh()};
  const text=node(row,'span',value);text.className='filter-value';
  row.append(cb,text);rows.push(row);
 }
 if(!options.length)node(list,'small','No known values — add one above.');
 search.oninput=()=>{metaQuery[tab]=search.value;const q=search.value.trim().toLowerCase();for(const row of rows)row.hidden=!row._value.toLowerCase().includes(q)};
 if(metaQuery[tab])search.oninput();
}
function pagerButton(parent,kind,label,disabled,onclick){
 const b=node(parent,'button','');b.className='pager-btn';b.disabled=!!disabled;
 if(typeof b.setAttribute==='function'){b.setAttribute('aria-label',label);b.title=label}
 const span=document.createElement('span');span.className='pager-icon';span.innerHTML=PAGER_ICONS[kind];b.append(span);
 b.onclick=()=>{if(!b.disabled&&onclick)onclick()};
 return b;
}
function pagerButtons(container,{pages=1,onGo=null}={}){
 const total=Math.max(1,Math.floor(Number(pages)||1));
 if(page>total-1)page=total-1;
 const pager=node(container,'div','');pager.className='pager';
 pagerButton(pager,'first','First page',page<=0,()=>onGo&&onGo(0));
 pagerButton(pager,'prev','Previous page',page<=0,()=>onGo&&onGo(page-1));
 const info=node(pager,'span','');info.className='page-info';
 node(info,'span','Page ');
 const input=document.createElement('input');input.type='number';input.className='page-input';input.min='1';input.max=String(total);input.value=String(page+1);input.inputMode='numeric';
 if(typeof input.setAttribute==='function')input.setAttribute('aria-label','Page number');
 const commit=()=>{const next=normalizePageInput(input.value,total);if(next===null){input.value=String(page+1);return}if(next!==page&&onGo)onGo(next)};
 input.onchange=commit;
 input.onkeydown=e=>{if(e.key==='Enter'){e.preventDefault();commit();if(typeof input.blur==='function')input.blur()}};
 info.append(input);
 node(info,'span',' / '+total);
 pagerButton(pager,'next','Next page',page>=total-1,()=>onGo&&onGo(page+1));
 return pager;
}
function renderCategories(stats){stats=stats||{};panel.replaceChildren();
 const all=Object.entries(stats.detections||{}).filter(([,v])=>v>0);
 node(panel,'small','Secrets masked by category');
 if(!all.length){node(panel,'p','No detections recorded yet.');return}
 const total=all.reduce((sum,[,v])=>sum+v,0);
 const colors=['rgba(25,113,194,.30)','rgba(47,158,68,.30)','rgba(217,72,15,.30)','rgba(112,72,232,.30)','rgba(230,119,0,.32)','rgba(12,133,153,.30)','rgba(194,37,92,.28)','rgba(92,148,13,.30)','rgba(59,91,219,.28)','rgba(174,62,201,.28)','rgba(240,140,0,.32)','rgba(0,148,117,.30)','rgba(155,72,28,.28)','rgba(34,139,230,.30)','rgba(214,51,108,.28)','rgba(95,168,16,.30)'];
 const colorFor=new Map(all.map(([name],i)=>[name,colors[i%colors.length]]));
 const entries=[...all].sort((a,b)=>{
  const cmp=categorySort.key==='name'?String(a[0]).localeCompare(String(b[0])):a[1]-b[1];
  return categorySort.dir==='asc'?cmp:-cmp;
 });
 const box=node(panel,'div','');box.className='categories-panel';
 const table=node(box,'table','');table.className='data-table categories-table';
 const thead=node(table,'thead','');const hr=node(thead,'tr','');
 for(const [label,key] of [['Name','name'],['Value','value'],['Share','share']]){
  const th=node(hr,'th','');
  const active=categorySort.key===key;
  if(typeof th.setAttribute==='function')th.setAttribute('aria-sort',active?(categorySort.dir==='asc'?'ascending':'descending'):'none');
  const btn=node(th,'button',label+(active?(categorySort.dir==='asc'?' ▲':' ▼'):''));
  btn.className='sort-btn';btn.type='button';
  btn.onclick=()=>{
   if(categorySort.key===key)categorySort.dir=categorySort.dir==='asc'?'desc':'asc';
   else{categorySort.key=key;categorySort.dir=key==='name'?'asc':'desc'}
   renderCategories(stats);
  };
 }
 const tbody=node(table,'tbody','');
 entries.forEach(([name,count])=>{
  const tr=node(tbody,'tr','');
  node(tr,'td',name);
  node(tr,'td',fmt(count));
  const pct=total?count/total*100:0;
  const share=node(tr,'td',String(Number(pct.toFixed(1)))+'%');
  share.className='share-cell';
  if(typeof share.style?.setProperty==='function'){
   share.style.setProperty('--share',pct+'%');
   share.style.setProperty('--bar-color',colorFor.get(name));
  }
 });
}
function renderRecommendations(data){
 data=data||{};lastData=data;panel.replaceChildren();
 const raw=data.recommendations||[];
 const facets=raw.length?{category:[...new Set(raw.map(row=>row.category).filter(value=>value!==null&&value!==undefined).map(String))].sort()}:{};
 renderFilterBar(panel,facets);
 const active=Object.entries(viewFilters()).filter(([,v])=>Array.isArray(v)&&v.length);
 const all=raw.filter(row=>active.every(([field,values])=>!values.length||values.includes(String(lookupValue(row,field)??''))));
 const pages=Math.max(1,Math.ceil(all.length/pageSize));
 if(page>=pages)page=pages-1;
 node(panel,'small','Scanned requests: '+(typeof data.scanned_requests==='number'?fmt(data.scanned_requests):(data.scanned_requests??'n/a')));
 const table=node(panel,'table','');table.className='data-table';
 const thead=node(table,'thead','');const hr=node(thead,'tr','');
 for(const [label,field] of [['Category','category'],['Matches',null],['Suggestion',null]]){
  const th=node(hr,'th','');node(th,'span',label);
  if(field)filterMenu(th,field,label,facets);
 }
 const tbody=node(table,'tbody','');
 const slice=all.slice(page*pageSize,(page+1)*pageSize);
 if(!all.length){const tr=node(tbody,'tr','');const td=node(tr,'td','No recommendations on this page.');td.colSpan=3}
 for(const row of slice){
  const tr=node(tbody,'tr','');
  node(tr,'td',row.category??'');
  node(tr,'td',typeof row.additional_matches_estimate==='number'?fmt(row.additional_matches_estimate):String(row.additional_matches_estimate??''));
  const td=node(tr,'td','');
  const suggestion=row.suggestion;
  const pre=node(td,'pre',suggestion===null||suggestion===undefined?'':JSON.stringify(suggestion,null,2));pre.style.margin='0';
 }
 if(all.length>pageSize)node(panel,'small','Showing '+(page*pageSize+1)+'–'+Math.min(all.length,(page+1)*pageSize)+' of '+all.length);
 pagerButtons(panel,{pages,onGo:p=>{page=p;renderRecommendations(data)}});
}
function renderInspector(){
 panel.replaceChildren();
 const area=node(panel,'textarea','');area.placeholder='Paste a prompt or a JSON request body…';area.rows=8;
 const actions=node(panel,'div','');actions.style.margin='10px 0';
 const run=node(actions,'button','Inspect (dry run)');
 const out=node(panel,'div','');
 run.onclick=async()=>{
  out.replaceChildren();const text=area.value;if(!text.trim())return;
  let body={text};
  try{const parsed=JSON.parse(text);if(parsed&&typeof parsed==='object'&&!Array.isArray(parsed))body=parsed}catch(e){}
  try{const data=await api('/inspect','POST',body);
   if(data.blocked){node(out,'p','Blocked by policy — nothing would be sent upstream.');return}
   const cols=node(out,'div','');cols.style.cssText='display:grid;grid-template-columns:repeat(auto-fit,minmax(260px,1fr));gap:12px';
   const left=node(cols,'div','');node(left,'small','Original (never sent or stored)');node(left,'pre',text);
   const right=node(cols,'div','');node(right,'small','Anonymized prompt');node(right,'pre',typeof data.masked==='string'?data.masked:JSON.stringify(data.masked,null,2));
   const types=Object.entries(data.detections||{}).filter(([,v])=>v>0);
   node(out,'small','Detections: '+((data.actions&&data.actions.masked)||0)+' masked, '+((data.actions&&data.actions.redacted)||0)+' redacted'+(types.length?' — '+types.map(([k,v])=>k+': '+v).join(', '):''));
   node(out,'small','Dry run: nothing was sent to any provider.');
  }catch(e){node(out,'p',e.message)}
 };
}
const openRows=new Set();
function rowKey(row){
 if(row.id!==undefined)return 'id:'+row.id;
 if(row.request_id!==undefined)return 'req:'+row.request_id;
 return JSON.stringify(row);
}
function eventDate(row){return new Date(row.timestamp??(row.first_seen*1000))}
function renderConfig(data){
 node(panel,'small','Effective configuration · read-only, secrets hidden');
 node(panel,'pre',JSON.stringify(data??null,null,2));
}
function listQuery(){
 const parts=['limit='+pageSize,'page='+(page+1)];
 const current=TABS[tab];
 if(eventMode&&current.modeFilter)parts.push('mode='+encodeURIComponent(eventMode));
 if(wouldDecision&&current.wouldFilter)parts.push('would_decision='+encodeURIComponent(wouldDecision));
 for(const [field,values] of Object.entries(viewFilters()))
  for(const value of values)parts.push(encodeURIComponent(field)+'='+encodeURIComponent(value));
 return '?'+parts.join('&');
}
function show(data,g){
 lastData=data;panel.replaceChildren();
 const current=TABS[tab], renderer=current.renderer;
 if(renderer==='raw'){node(panel,'pre',data??'');return}
 if(renderer==='recommendations'){renderRecommendations(data);return}
 if(renderer==='config'){renderConfig(data);return}
 data=data||{};
 const rows=data.events||data.findings||[];
 const facets=data.facets||{};
 renderFilterBar(panel,facets);
 const table=node(panel,'table','');table.className='data-table';
 const thead=node(table,'thead','');const hr=node(thead,'tr','');
 const columns=data.findings?[['Time',null],['Category','category'],['Provider','provider'],['Model','model'],['Effort','effort'],['Details',null],['',null]]
  :renderer==='logs'?[['Time',null],['Message','message'],['Provider','provider'],['Model','model'],['Effort','effort'],['Details',null]]
  :[['Time',null],['Decision','decision'],['Provider','provider'],['Model','model'],['Effort','effort'],['Details',null]];
 for(const [label,field] of columns){
  const th=node(hr,'th','');node(th,'span',label);
  if(field)filterMenu(th,field,label,facets);
 }
 const tbody=node(table,'tbody','');
 if(!rows.length){const tr=node(tbody,'tr','');const td=node(tr,'td','No entries on this page.');td.colSpan=columns.length}
 if(data.events)rows.reverse();
 for(const row of rows){const tr=node(tbody,'tr','');
  const date=eventDate(row);
  node(tr,'td',Number.isFinite(date.getTime())?date.toLocaleTimeString():'');
  node(tr,'td',row.mode==='shadow'?'shadow: '+(row.would_decision||row.decision||row.message||row.category||''):(row.decision||row.message||row.category||''));
  providerCell(node(tr,'td',''),row.provider);
  node(tr,'td',row.model||'');
  node(tr,'td',row.effort||'');
  const key=rowKey(row);
  const detail=node(node(tr,'td',''),'details','');node(detail,'summary','Metadata');node(detail,'pre',JSON.stringify(row,null,2));
  if(openRows.has(key))detail.open=true;
  detail.ontoggle=()=>{if(detail.open)openRows.add(key);else openRows.delete(key)};
  if(data.findings)node(node(tr,'td',''),'button','Dismiss false positive').onclick=async()=>{
   try{await api('/discovery/findings/'+encodeURIComponent(row.id)+'/dismiss','POST');if(g===generation)refresh()}
   catch(e){if(g===generation)$('#status').textContent=e.message}};
 }
 const pages=Math.max(1,Number(data.pages)>0?Number(data.pages):Math.ceil((Number(data.total)||rows.length||1)/pageSize));
 pagerButtons(panel,{pages,onGo:p=>{page=p;refresh()}});
}
async function refresh(){const g=++generation;
 if(refreshTimer){clearTimeout(refreshTimer);refreshTimer=0}
 try{const stats=await api('/stats');if(g!==generation)return;
 $('main').hidden=false;$('form').hidden=true;$('#logout').hidden=false;if(!idleTimer)startIdle();
 renderCards(stats);
 tabs.forEach((b,i)=>b.classList.toggle('active',i===tab));
 const current=TABS[tab];
 if(current.renderer==='inspector'){if(!panel.querySelector('textarea'))renderInspector();$('#status').textContent='Inspector · dry run, nothing is sent upstream';return}
 if(current.renderer==='categories'){renderCategories(stats);$('#status').textContent=statusLabel(stats);return}
 const query=current.list?listQuery():'';
 const data=await api(current.path+query);if(g!==generation)return;
 const pages=Math.max(1,Number(data.pages)||1);
 if(current.list&&page>=pages){page=pages-1;return refresh()}
 show(data,g);$('#status').textContent=statusLabel(stats,current.refresh?refreshLabel():'');
 }catch(e){if(g!==generation)return;if($('main').hidden||e.message==='Invalid management key')return disconnect(e.message);panel.textContent=e.message}
 if(TABS[tab].refresh&&refreshMs)refreshTimer=setTimeout(()=>{refreshTimer=0;if(g===generation)refresh()},refreshMs);
}
tabs.forEach((b,i)=>{const current=TABS[i];if(!current)return;b.textContent=current.name;b.onclick=()=>{tab=i;resetPaging();lastData=null;panel.textContent='Loading…';refresh()}});
$('form').onsubmit=e=>{e.preventDefault();key=$('input').value;$('input').value='';store.set(key);refresh()};
$('#logout').onclick=()=>disconnect('Logged out');
$('#interval').onchange=e=>{refreshMs=Number(e.target.value)||0;try{localStorage.setItem('camoai_refresh_ms',String(refreshMs))}catch(err){}startStats();if(refreshTimer){clearTimeout(refreshTimer);refreshTimer=0}if(key&&TABS[tab].refresh&&refreshMs)refresh();else if(TABS[tab].refresh)$('#status').textContent='Auto-refresh off'};
$('#window').onchange=e=>{windowMs=Number(e.target.value)||300000;try{localStorage.setItem('camoai_chart_window',String(windowMs))}catch(err){}if(lastStats)renderCards(lastStats)};
if($('#interval'))$('#interval').value=String(refreshMs);
if($('#window'))$('#window').value=String(windowMs);
if($('#page-size')){$('#page-size').value=String(pageSize);$('#page-size').onchange=e=>{const value=Number(e.target.value);if(!PAGE_OPTIONS.includes(value))return;pageSize=value;try{localStorage.setItem('camoai_page_size',String(pageSize))}catch(err){}resetPaging();if(key)refresh()}}
if($('#mode-filter'))$('#mode-filter').onchange=e=>{eventMode=e.target.value;resetPaging();if(key)refresh()};
if($('#would-filter'))$('#would-filter').onchange=e=>{wouldDecision=e.target.value;resetPaging();if(key)refresh()};
$('#now').onclick=()=>{if(!key)return;refresh()};
if(key)refresh();
