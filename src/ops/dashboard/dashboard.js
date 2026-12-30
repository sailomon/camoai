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
 {name:'Diagnose',path:null,renderer:'diagnose'}
];
const DIAGNOSE_INDEX=TABS.findIndex(tab=>tab.renderer==='diagnose');
const store={get(){try{return sessionStorage.getItem('camoai_admin_key')||''}catch(e){return''}},set(v){try{sessionStorage.setItem('camoai_admin_key',v)}catch(e){}},remove(){try{sessionStorage.removeItem('camoai_admin_key')}catch(e){}}};
const DEFAULT_KEY='camoai';
let key=store.get(), tab=0, generation=0, autoLogin=false, view='dashboard';
const VIEW_KEY='camoai_view';
const VIEWS=['dashboard','console','settings'];
const START_VIEW_KEY='camoai_start_view';
const START_VIEWS=['last','dashboard','console','settings'];
let startView='last';
try{const savedStart=localStorage.getItem(START_VIEW_KEY);if(START_VIEWS.includes(savedStart))startView=savedStart}catch(e){}
try{const savedView=startView==='last'?localStorage.getItem(VIEW_KEY):startView;if(VIEWS.includes(savedView))view=savedView}catch(e){}
const SETTINGS_GROUPS_KEY='camoai_settings_groups';
const THEME_KEY='camoai_theme';
let pendingRestart=[], restartPrimed=false;
function updateRestartIndicator(restart){
 pendingRestart=Array.isArray(restart)?restart.filter(item=>typeof item==='string'):[];
 const btn=$('#restart-required');
 if(!btn)return;
 btn.hidden=!pendingRestart.length;
 if(pendingRestart.length){
  const text='Restart required to apply: '+pendingRestart.join(', ')+'. Restart CamoAI outside the dashboard.';
  btn.title=text;
  if(typeof btn.setAttribute==='function'){btn.setAttribute('aria-label',text)}
 }else{
  btn.title='Restart required';if(typeof btn.setAttribute==='function')btn.setAttribute('aria-label','Restart required');
 }
}
function resolvedTheme(theme){
 if(theme==='dark'||theme==='light')return theme;
 try{if(typeof matchMedia==='function'&&matchMedia('(prefers-color-scheme: dark)').matches)return 'dark'}catch(e){}
 return 'light';
}
function currentTheme(){return document.documentElement&&document.documentElement.dataset&&document.documentElement.dataset.theme==='dark'?'dark':'light'}
function applyTheme(theme,save){
 if(theme!=='light'&&theme!=='dark'&&theme!=='system')theme='system';
 const resolved=resolvedTheme(theme);
 if(document.documentElement){document.documentElement.dataset.theme=resolved}
 if(save){try{localStorage.setItem(THEME_KEY,theme)}catch(e){}}
 const btn=$('#theme-toggle');
 if(btn){const next=resolved==='dark'?'light':'dark',label='Switch to '+next+' theme';if(typeof btn.setAttribute==='function'){btn.setAttribute('aria-label',label);btn.title=label}}
}
try{const savedTheme=localStorage.getItem(THEME_KEY);applyTheme(savedTheme==='dark'||savedTheme==='light'||savedTheme==='system'?savedTheme:'system',false)}catch(e){applyTheme('system',false)}
if(typeof matchMedia==='function'){try{matchMedia('(prefers-color-scheme: dark)').addEventListener('change',()=>{try{const saved=localStorage.getItem(THEME_KEY);if(!saved||saved==='system')applyTheme('system',false)}catch(e){applyTheme('system',false)}})}catch(e){}}
if(!key&&typeof fetch==='function'){key=DEFAULT_KEY;autoLogin=true}
const PAGE_OPTIONS=[10,25,50,100,250];
const PAGE_KEY='camoai_page_size';
let page=0, pageSize=25, eventMode='', wouldDecision='';
const filterState={}, metaField={}, metaQuery={}; let lastData=null;
let diagnoseMode='selftest', diagnoseDraft='', diagnoseDryRunResult=null;
let traceEvents=[], traceEventsLoaded=false, traceEventsLoading=false, traceEventsError='';
let traceSelectedKey='', traceEventFallback=null, traceSource='';
let doctorResults=[], doctorRunning=false, doctorError='', doctorSource='', doctorSummary=null, doctorScope='', doctorTrace=null, doctorUnsupported=false, doctorFallbackStatus='';
let authEpoch=0, dryRunSeq=0, traceRequestSeq=0, doctorSeq=0, traceLoadPromise=null;
function resetDiagnoseState(){
 authEpoch++;dryRunSeq++;traceRequestSeq++;doctorSeq++;
 diagnoseMode='selftest';diagnoseDraft='';diagnoseDryRunResult=null;
 traceEvents=[];traceEventsLoaded=false;traceEventsLoading=false;traceEventsError='';traceLoadPromise=null;
 traceSelectedKey='';traceEventFallback=null;traceSource='';
 doctorResults=[];doctorRunning=false;doctorError='';doctorSource='';doctorSummary=null;doctorScope='';doctorTrace=null;doctorUnsupported=false;doctorFallbackStatus='';
}
try{const rawPage=localStorage.getItem(PAGE_KEY);if(rawPage!==null){const saved=Number(rawPage);if(PAGE_OPTIONS.includes(saved))pageSize=saved}}catch(e){}
function resetPaging(){page=0}
const IDLE_KEY='camoai_idle_minutes';
let idleMinutes=15;
try{const rawIdle=localStorage.getItem(IDLE_KEY);if(rawIdle!==null){const saved=Number(rawIdle);if(Number.isInteger(saved)&&saved>=0&&saved<=15)idleMinutes=saved}}catch(e){}
const IDLE_MAX_MINUTES=15;
let deadline=0, idleTimer=0, statsTimer=0, refreshTimer=0, refreshMs=2000;
const REFRESH_KEY='camoai_refresh_ms';
const REFRESH_OPTIONS=[0,1000,2000,5000,10000,30000];
try{const rawRefresh=localStorage.getItem(REFRESH_KEY);if(rawRefresh!==null){const saved=Number(rawRefresh);if(REFRESH_OPTIONS.includes(saved))refreshMs=saved}}catch(e){}
function idleMs(){return idleMinutes*60*1000}
function touch(){if(key&&idleMinutes>0)deadline=Date.now()+idleMs()}
function stopStats(){if(statsTimer)clearInterval(statsTimer);statsTimer=0}
function startStats(){stopStats();if(!key||!refreshMs)return;
 statsTimer=setInterval(async()=>{if(!key)return;try{const stats=await api('/stats');if(!key)return;if(view==='dashboard'){renderCards(stats);$('#status').textContent=statusLabel(stats,refreshLabel())}else if(view==='settings'){$('#status').textContent=statusLabel(stats)+' · Settings'}else{const current=TABS[tab];if(current.renderer!=='inspector')$('#status').textContent=statusLabel(stats,current.refresh?refreshLabel():'')}}catch(e){}},refreshMs)}
function stopIdle(){if(idleTimer)clearInterval(idleTimer);if(refreshTimer)clearTimeout(refreshTimer);refreshTimer=0;stopStats();idleTimer=0;$('#idle').hidden=true}
function refreshLabel(){return refreshMs?'Refreshing every '+(refreshMs/1000)+' s':'Auto-refresh off'}
function formatUptime(seconds){if(typeof seconds!=='number'||!Number.isFinite(seconds)||seconds<0)return 'brak danych';const total=Math.floor(seconds);const d=Math.floor(total/86400),h=Math.floor(total%86400/3600),m=Math.floor(total%3600/60),s=total%60;const parts=[];if(d)parts.push(d+'d');if(d||h)parts.push(h+'h');if(d||h||m)parts.push(m+'m');parts.push(s+'s');return parts.join(' ')}
function statusLabel(stats,extra){const uptime=formatUptime(stats&&stats.uptime_seconds);return 'Updated '+new Date().toLocaleTimeString()+' · '+(uptime==='brak danych'?uptime:'Up '+uptime)+(extra?' · '+extra:'')}
function idleLabel(){const s=Math.ceil((deadline-Date.now())/1000);return 'Session expires in '+String(Math.floor(s/60)).padStart(2,'0')+':'+String(s%60).padStart(2,'0')}
function startIdle(){
 if(idleMinutes>0){
  deadline=Date.now()+idleMs();
  $('#idle').hidden=false;$('#idle').textContent='Session expires in '+String(idleMinutes).padStart(2,'0')+':00';
  if(!idleTimer)idleTimer=setInterval(()=>{if(idleMinutes<=0){$('#idle').hidden=true;return}const left=deadline-Date.now();if(left<=0){disconnect('Signed out after '+idleMinutes+' minutes of inactivity');return}$('#idle').textContent=idleLabel()},250);
 }else{
  if(idleTimer){clearInterval(idleTimer);idleTimer=0}
  deadline=0;$('#idle').hidden=true;
 }
 startStats();
}
function setIdleMinutes(value){
 if(!Number.isInteger(value)||value<0||value>IDLE_MAX_MINUTES)return;
 idleMinutes=value;try{localStorage.setItem(IDLE_KEY,String(idleMinutes))}catch(e){}
 if(key)startIdle();
}
function applyRefreshMs(value){
 value=Number(value);
 if(!REFRESH_OPTIONS.includes(value))return;
 refreshMs=value;try{localStorage.setItem(REFRESH_KEY,String(refreshMs))}catch(e){}
 if($('#interval'))$('#interval').value=String(refreshMs);
 startStats();
 if(refreshTimer){clearTimeout(refreshTimer);refreshTimer=0}
 const pageRefresh=view==='console'&&TABS[tab].refresh;
 if(key&&pageRefresh&&refreshMs)refresh();
 else if(pageRefresh&&!refreshMs)$('#status').textContent='Auto-refresh off';
 else if(view==='dashboard')$('#status').textContent=statusLabel(lastStats,refreshLabel());
}
function applyPageSize(value){
 value=Number(value);
 if(!PAGE_OPTIONS.includes(value))return;
 pageSize=value;try{localStorage.setItem(PAGE_KEY,String(pageSize))}catch(e){}
 if($('#page-size'))$('#page-size').value=String(pageSize);
 resetPaging();
 if(key&&view!=='settings')refresh();
}
function applyStartView(value){
 if(!START_VIEWS.includes(value))return;
 startView=value;try{localStorage.setItem(START_VIEW_KEY,startView)}catch(e){}
}
function applyThemePreference(value){if(value==='light'||value==='dark'||value==='system')applyTheme(value,true)}
function themePreference(){try{const saved=localStorage.getItem(THEME_KEY);return saved==='light'||saved==='dark'||saved==='system'?saved:'system'}catch(e){return 'system'}}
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
function disconnect(message){generation++; autoLogin=false; key=''; store.remove(); stopIdle(); resetPaging(); for(const k in filterState)delete filterState[k]; lastData=null; restartPrimed=false; updateRestartIndicator([]); resetDiagnoseState(); $('main').hidden=true; $('form').hidden=false; $('#logout').hidden=true; if($('#default-password-warning'))$('#default-password-warning').hidden=true; panel.replaceChildren(); $('#cards').replaceChildren(); $('#status').textContent=message}
async function api(path,method='GET',body){
 const options={method,headers:{Authorization:'Bearer '+key},cache:'no-store',redirect:'error',credentials:'omit'};
 if(body!==undefined){options.headers['Content-Type']='application/json';options.body=JSON.stringify(body)}
 const r=await fetch(path,options);
 if(!r.ok){let message=r.status===401?'Invalid management key':`HTTP ${r.status} · Check whether this feature is enabled`;try{const data=await r.json();if(data&&data.error){const detail=typeof data.error==='string'?data.error:(data.error.message||'');if(detail&&r.status!==401)message=detail}}catch(e){}const error=Error(message);error.status=r.status;throw error}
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
 if(info.minRaw<0)svg.append(svgNode('line',{x1:0,x2:W,y1:info.zeroY.toFixed(1),y2:info.zeroY.toFixed(1),stroke:'#b7c9c4','stroke-width':'1','stroke-dasharray':'3 4','vector-effect':'non-scaling-stroke',class:'zero-line'}));
 const cross=svgNode('line',{y1:0,y2:H,stroke:'#11594f','stroke-width':'1','stroke-dasharray':'4 3',opacity:'0.7','vector-effect':'non-scaling-stroke',display:'none',class:'cross-line'});
 svg.append(cross);
 const dots=info.groups.map(g=>{
  const dot=svgNode('circle',{r:'4.5',fill:g.color,stroke:'white','stroke-width':'1.5',display:'none',class:'chart-dot'});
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
function element(parent,tag,cls,text){
 const n=node(parent,tag,text===undefined||text===null?'':String(text));
 if(cls)n.className=cls;
 return n;
}
function setAttr(n,name,value){if(n&&typeof n.setAttribute==='function')n.setAttribute(name,String(value))}
function safeJSON(value,space){
 try{return JSON.stringify(value,null,space)}catch(e){return 'not reported'}
}
function validInspectResult(data){
 if(!data||typeof data!=='object'||Array.isArray(data)||typeof data.blocked!=='boolean'||!Object.prototype.hasOwnProperty.call(data,'masked'))return false;
 if(data.blocked)return true;
 return Boolean(data.detections&&typeof data.detections==='object'&&!Array.isArray(data.detections)&&data.actions&&typeof data.actions==='object'&&!Array.isArray(data.actions));
}
function traceValue(value){
 if(value===undefined||value===null||value==='')return 'not reported';
 if(typeof value==='number')return Number.isFinite(value)?String(value):'not reported';
 if(typeof value==='boolean')return value?'yes':'no';
 if(typeof value==='object')return safeJSON(value);
 const text=String(value);
 return text||'not reported';
}
function traceTimestamp(row){
 if(!row||(row.timestamp===undefined&&row.first_seen===undefined))return 'not reported';
 const date=eventDate(row);
 return Number.isFinite(date.getTime())?date.toLocaleString():'not reported';
}
function traceIdInfo(row){
 row=row||{};
 const raw=row.request_id!==undefined&&row.request_id!==null?row.request_id:(row.id!==undefined&&row.id!==null?row.id:null);
 if(raw===null||raw===undefined)return {label:'event',kind:'',dryRun:false};
 const text=String(raw);
 if(/^inspect-\d+$/.test(text))return {label:'management dry-run #'+text,kind:'inspect',dryRun:true};
 if(/^doctor-\d+$/.test(text))return {label:'management dry-run #'+text,kind:'doctor',dryRun:true};
 return {label:'#'+text,kind:'',dryRun:false};
}
function stagesText(stages){
 if(!stages||typeof stages!=='object')return 'not reported';
 if(Array.isArray(stages)){
  const parts=stages.map(stage=>{
   if(stage&&typeof stage==='object'&&!Array.isArray(stage)){
    const name=stage.name||stage.stage||stage.id||'stage';
    const ms=stage.ms!==undefined?stage.ms:(stage.duration_ms!==undefined?stage.duration_ms:stage.value);
    return name+': '+traceValue(ms);
   }
   return traceValue(stage);
  });
  return parts.length?parts.join(', '):'not reported';
 }
 const entries=Object.entries(stages);
 if(!entries.length)return 'not reported';
 return entries.map(([name,value])=>name+': '+traceValue(value)).join(', ');
}
function detectorText(detector){
 if(!detector||typeof detector!=='object'||Array.isArray(detector))return 'not reported';
 const entries=['enabled','active_rules','neural_engine'].filter(key=>detector[key]!==undefined&&detector[key]!==null)
  .map(key=>key+': '+traceValue(detector[key]));
 if(entries.length)return entries.join(', ');
 const all=Object.entries(detector).filter(([,value])=>value!==undefined&&value!==null).map(([key,value])=>key+': '+traceValue(value));
 return all.length?all.join(', '):'not reported';
}
function cacheText(cache){
 if(!cache||typeof cache!=='object'||Array.isArray(cache))return traceValue(cache);
 const entries=Object.entries(cache).filter(([,value])=>value!==undefined&&value!==null).map(([key,value])=>key+': '+traceValue(value));
 return entries.length?entries.join(', '):'not reported';
}
function restoreText(restore){
 if(!restore||typeof restore!=='object'||Array.isArray(restore))return traceValue(restore);
 const entries=['enabled','supported','skipped','applied','verified','reversible_verified','masked_tokens','redacted_values','irreversible_redactions','reason']
  .filter(key=>restore[key]!==undefined&&restore[key]!==null).map(key=>key+': '+traceValue(restore[key]));
 return entries.length?entries.join(', '):'not reported';
}
function restoreVerification(restore,blocked){
 if(blocked){
  const skipped=restore&&restore.skipped===true?' Restore was skipped.':'';
  return {state:'blocked',label:'Restore not verified: the request was blocked by policy; nothing would be sent upstream.'+skipped};
 }
 if(!restore||typeof restore!=='object'||Array.isArray(restore))return {state:'unknown',label:'Restore verification: not reported by the server.'};
 const irreversible=restore.irreversible_redactions===true||Number(restore.irreversible_redactions)>0;
 if(restore.skipped===true||restore.enabled===false||(restore.supported===false&&restore.enabled!==true)){
  return {state:'skipped',label:'Restore skipped (not applied); irreversible redactions are never restored.'};
 }
 if(restore.reason==='restore_mismatch'||(restore.verified===false&&restore.reversible_verified===false&&!irreversible)){
  return {state:'mismatch',label:'Restore mismatch: reversible tokens were not verified as restored (reason: '+traceValue(restore.reason)+').'};
 }
 if(irreversible||restore.reason==='irreversible_redactions'){
  if(restore.reversible_verified===true)return {state:'irreversible',label:'Reversible masked tokens were restored and verified, but irreversible redactions remain [REDACTED] and cannot be restored; overall restore is not fully verified.'};
  if(restore.verified===true)return {state:'irreversible',label:'Restore verified for reversible masked tokens, but irreversible redactions remain [REDACTED] and cannot be restored.'};
  return {state:'irreversible',label:'Irreversible redactions remain [REDACTED] and cannot be restored; masked tokens were not confirmed as restored.'};
 }
 if(restore.verified===true)return {state:'verified',label:'Restore verified: reversible masked tokens were restored and matched the original in memory (restored content is not returned or stored).'};
 if(restore.reversible_verified===true)return {state:'reversible',label:'Reversible masked tokens were restored and verified; overall restore is not marked verified.'};
 if(restore.verified===false)return {state:'failed',label:'Restore was not verified (reason: '+traceValue(restore.reason)+').'};
 return {state:'unknown',label:'Restore verification: not reported by the server.'};
}
function detectionText(detections){
 if(!detections||typeof detections!=='object')return 'not reported';
 const entries=Object.entries(detections).filter(([,value])=>Number(value)>0).map(([name,value])=>name+': '+value);
 return entries.length?entries.join(', '):'none';
}
function actionText(actions){
 if(!actions||typeof actions!=='object')return 'not reported';
 const entries=['masked','redacted','blocked','flagged'].filter(key=>actions[key]!==undefined&&actions[key]!==null)
  .map(key=>key+': '+traceValue(actions[key]));
 return entries.length?entries.join(', '):'not reported';
}
function rulesText(rules){
 if(!rules||typeof rules!=='object')return 'not reported';
 const entries=Object.entries(rules).filter(([,value])=>value!==undefined&&value!==null).map(([key,value])=>key+': '+traceValue(value));
 return entries.length?entries.join(', '):'not reported';
}
function decisionValue(row){
 const value=row&&row.decision!==undefined?row.decision:(row&&row.would_decision);
 return traceValue(value);
}
function traceRowBlocked(row){
 if(!row||typeof row!=='object'||Array.isArray(row))return false;
 if(String(row.mode||'').toLowerCase()==='shadow')return false;
 return String(row.decision||'').toLowerCase()==='blocked'||Boolean(row.restore&&row.restore.reason==='blocked');
}
function explainDecision(row,dryRun){
 row=row||{};
 const decision=String(row.decision||'').toLowerCase();
 const would=String(row.would_decision||'').toLowerCase();
 const mode=String(row.mode||'').toLowerCase();
 const status=Number(row.status);
 const probe=dryRun?' This local dry run did not send a request upstream.':'';
 if(mode==='shadow'){
  if(dryRun)return 'Shadow mode would evaluate the request unchanged.'+probe+' Would-be decision: '+(would||'not reported')+'.';
  return 'Shadow mode forwarded the original request unchanged. Would-be decision: '+(would||'not reported')+'.';
 }
 if(decision==='blocked')return 'Blocked by policy: the request did not reach an upstream provider.';
 if(decision==='failed'||row.error_code||(Number.isFinite(status)&&status>=400))return 'The request failed. Check status and error details in the trace.';
 if(decision==='masked')return dryRun?'Sensitive data would be masked.'+probe:'Sensitive data was masked before the request was forwarded upstream.';
 if(decision==='redacted')return dryRun?'Sensitive data would be redacted.'+probe:'Sensitive data was redacted before the request was forwarded upstream.';
 if(decision==='routed')return dryRun?'The request would be routed to another provider.'+probe:'The request was routed to another provider.';
 if(decision==='allowed')return dryRun?'Allowed: no blocking, masking, or redaction action would be applied.'+probe:'Allowed: no blocking, masking, or redaction action was applied.';
 if(row.status===undefined&&row.decision===undefined&&row.message)return 'This live log event does not include a policy decision.';
 return 'Decision was not reported for this event.';
}
function buildTraceStages(row){
 const r=row||{};
 const idInfo=traceIdInfo(r);
 const cache=r.cache&&typeof r.cache==='object'&&!Array.isArray(r.cache)?r.cache:null;
 const cacheValue=(flat,nested)=>r[flat]!==undefined?r[flat]:(cache&&cache[nested]!==undefined?cache[nested]:undefined);
 const metadataRows=[
  ['request_id',traceValue(r.request_id)],['timestamp',traceTimestamp(r)],['mode',traceValue(r.mode)],
  ['provider',traceValue(r.provider)],['model',traceValue(r.model)],['effort',traceValue(r.effort)],
  ['protocol',traceValue(r.protocol)],['transport',traceValue(r.transport)],
  ['project',traceValue(r.project)],['application',traceValue(r.application)],
  ['gateway_credential',traceValue(r.gateway_credential)]
 ];
 if(r.id!==undefined&&r.id!==null&&(r.request_id===undefined||r.request_id===null))metadataRows.splice(1,0,['id',traceValue(r.id)]);
 if(idInfo.dryRun)metadataRows.push(['trace_kind','management dry-run'+(idInfo.kind?' ('+idInfo.kind+')':'')+' — trace-only ID, no upstream traffic']);
 metadataRows.push(['passthrough',traceValue(r.passthrough)]);
 return [
  {title:'Request metadata & routing',rows:metadataRows},
  {title:'Cache',rows:[
   ['cache_hits',traceValue(cacheValue('cache_hits','hits'))],
   ['cache_misses',traceValue(cacheValue('cache_misses','misses'))],
   ['cache_waits',traceValue(cacheValue('cache_waits','waits'))]
  ]},
  {title:'Policy, detection, rules & actions',rows:[
   ['rules',rulesText(r.rules)],['detections',detectionText(r.detections)],['actions',actionText(r.actions)]
  ]},
  {title:'Decision & outcome',rows:[
   ['decision',decisionValue(r)],['would_decision',traceValue(r.would_decision)],
   ['would_actions',actionText(r.would_actions)],['would_route',traceValue(r.would_route)],
   ['would_route_provider',traceValue(r.would_route_provider)],
   ['restore',restoreText(r.restore)],['restore_verification',r.restore===undefined||r.restore===null?'not reported':restoreVerification(r.restore,traceRowBlocked(r)).label]
  ]},
  {title:'Upstream attempts, backoff & timing',rows:[
   ['stages',stagesText(r.stages)],
   ['upstream_attempts',traceValue(r.upstream_attempts)],['upstream_backoff_ms',traceValue(r.upstream_backoff_ms)],
   ['upstream_ms',traceValue(r.upstream_ms)],['processing_ms',traceValue(r.processing_ms)],
   ['duration_ms',traceValue(r.duration_ms)]
  ]},
  {title:'Shadow, error & status',rows:[
   ['status',traceValue(r.status)],['error_code',traceValue(r.error_code)],
   ['shadow_errors',traceValue(r.shadow_errors)],['level',traceValue(r.level)],
   ['component',traceValue(r.component)],['message',traceValue(r.message)]
  ]}
 ];
}
function renderTraceStages(parent,stages){
 const wrap=element(parent,'div','trace-stages');
 for(const stage of stages){
  const block=element(wrap,'div','trace-stage'+(/timing/i.test(stage.title)?' trace-timing':''));
  element(block,'strong','trace-stage-title',stage.title);
  for(const [label,value] of stage.rows){
   const line=element(block,'div','trace-row');
   element(line,'span','trace-label',label);
   element(line,'span','trace-value',value);
  }
 }
 return wrap;
}
function maskedDisplay(data){
 if(!data||data.masked===undefined||data.masked===null)return 'not reported';
 return typeof data.masked==='string'?data.masked:safeJSON(data.masked,2);
}
function renderMaskedDiff(parent,original,data,labels){
 const wrap=element(parent,'div','diff-grid');
 const left=element(wrap,'div','diff-pane');
 element(left,'small',null,(labels&&labels.original)||'Original (never sent upstream)');
 element(left,'pre','diff-original',original===undefined||original===null?'not reported':String(original));
 const right=element(wrap,'div','diff-pane');
 element(right,'small',null,(labels&&labels.masked)||'Masked (dry run)');
 element(right,'pre','diff-masked',maskedDisplay(data));
 return wrap;
}
function inspectTraceStages(original,data,kind,extras){
 extras=extras||{};
 const blocked=Boolean(data&&data.blocked);
 const detections=detectionText(data&&data.detections);
 const actions=actionText(data&&data.actions);
 const outcome=blocked?'blocked by policy':(data&&data.detections&&Object.values(data.detections).some(value=>Number(value)>0)?'sensitive data handled in dry run':'allowed');
 const restore=extras.restore!==undefined?extras.restore:(data&&data.restore);
 const trace=extras.trace!==undefined?extras.trace:(data&&data.trace);
 const detector=extras.detector!==undefined?extras.detector:((data&&data.detector)||(trace&&trace.detector));
 const verification=restoreVerification(restore,blocked);
 const stages=trace&&trace.stages;
 const duration=trace&&trace.duration_ms!==undefined?trace.duration_ms:(data&&data.duration_ms);
 return [
  {title:'Dry-run input',rows:[
   ['mode','dry run / POST /inspect'],['format',kind||'text'],
   ['privacy','the backend stores no prompt text; nothing was sent upstream']
  ]},
  {title:'Detection → masking trace',rows:[
   ['detections',detections],['actions',actions],
   ['masked output',blocked?'not reported (blocked)':(data&&data.masked!==undefined&&data.masked!==null?'present':'not reported')]
  ]},
  {title:'Restore verification',rows:[
   ['verification',verification.label],
   ['supported',traceValue(restore&&restore.supported)],
   ['masked_tokens',traceValue(restore&&restore.masked_tokens)],
   ['redacted_values',traceValue(restore&&restore.redacted_values)],
   ['irreversible_redactions',traceValue(restore&&restore.irreversible_redactions)],
   ['reversible_verified',traceValue(restore&&restore.reversible_verified)],
   ['verified',traceValue(restore&&restore.verified)],
   ['reason',restore&&restore.reason!==undefined?traceValue(restore.reason):'not reported'],
   ['restore',restoreText(restore)]
  ]},
  {title:'Detector & trace metadata',rows:[
   ['detector',detectorText(detector)],
   ['dry_run',trace&&trace.dry_run!==undefined?traceValue(trace.dry_run):'not reported'],
   ['trace_mode',trace&&trace.mode!==undefined?traceValue(trace.mode):'not reported'],
   ['trace_stages',stagesText(stages)],
   ['trace_cache',trace&&trace.cache!==undefined?cacheText(trace.cache):'not reported'],
   ['trace_actions',trace&&trace.actions!==undefined?actionText(trace.actions):'not reported']
  ]},
  {title:'Decision & outcome',rows:[
   ['blocked',blocked?'yes':'no'],['outcome',outcome]
  ]},
  {title:'Timing',rows:[
   ['duration_ms',traceValue(duration)],
   ['mask_ms',traceValue(stages&&stages.mask_ms)],
   ['restore_ms',traceValue(stages&&stages.restore_ms)],
   ['processing_ms',traceValue(data&&data.processing_ms)],
   ['upstream_ms',traceValue(data&&data.upstream_ms)]
  ]}
 ];
}
function renderDryRunResult(out,raw,data){
 out.replaceChildren();
 element(out,'p','diagnose-dry-note','Dry run — nothing was sent upstream.');
 if(data&&data.blocked)element(out,'p','diagnose-blocked','Blocked by policy — dry run stopped; nothing would be sent upstream.');
 const restore=data&&data.restore;
 const verification=restoreVerification(restore,Boolean(data&&data.blocked));
 element(out,'p','diagnose-restore restore-'+verification.state,verification.label);
 element(out,'h4',null,'Original → masked');
 renderMaskedDiff(out,raw,data,{original:'Original (not stored)',masked:data&&data.blocked?'Masked (blocked)':'Masked (dry run)'});
 element(out,'p','diagnose-counts','Detections: '+detectionText(data&&data.detections)+' · Actions: '+actionText(data&&data.actions));
 renderTraceStages(out,inspectTraceStages(raw,data,'text or JSON request body'));
}
function renderDryRunSection(){
 const wrap=element(panel,'section','diagnose-card dry-run-card');
 element(wrap,'h3',null,'Dry-run trace');
 element(wrap,'p','diagnose-note','Paste plain text or an optional JSON request body. Dry run only: nothing is sent upstream.');
 const area=element(wrap,'textarea','diagnose-input');
 area.value=diagnoseDraft;area.placeholder='Paste text or JSON request body…';area.rows=6;
 setAttr(area,'aria-label','Text or JSON for dry-run trace');
 area.oninput=()=>{diagnoseDraft=area.value};
 const actions=element(wrap,'div','diagnose-actions');
 const run=element(actions,'button','diagnose-run','Trace dry run');
 setAttr(run,'type','button');
 const out=element(wrap,'div','diagnose-dry-output');
 if(diagnoseDryRunResult){
  if(diagnoseDryRunResult.error)element(out,'p','diagnose-error','Dry-run error: '+diagnoseDryRunResult.error);
  else renderDryRunResult(out,diagnoseDryRunResult.raw,diagnoseDryRunResult.data);
 }
 run.onclick=async()=>{
  diagnoseDraft=area.value;
  const raw=area.value;
  if(!raw.trim()){out.replaceChildren();element(out,'p','diagnose-error','Enter text or JSON to trace.');return}
  let body={text:raw};
  try{const parsed=JSON.parse(raw);if(parsed&&typeof parsed==='object'&&!Array.isArray(parsed))body=parsed}catch(e){}
  const epoch=authEpoch, sessionKey=key, seq=++dryRunSeq;
  run.disabled=true;out.replaceChildren();element(out,'p','diagnose-loading','Running dry-run trace…');
  try{
   const data=await api('/inspect','POST',body);
   if(epoch!==authEpoch||key!==sessionKey||seq!==dryRunSeq)return;
   if(!validInspectResult(data))throw Error('Malformed /inspect response.');
   diagnoseDryRunResult={raw,data};
   renderDryRunResult(out,raw,data);
  }catch(e){
   if(epoch!==authEpoch||key!==sessionKey||seq!==dryRunSeq)return;
   const message=(e&&e.message)||String(e);
   diagnoseDryRunResult={raw,error:message};
   out.replaceChildren();element(out,'p','diagnose-error','Dry-run error: '+message);
  }finally{if(epoch===authEpoch&&key===sessionKey&&seq===dryRunSeq)run.disabled=false}
 };
}
function traceEventLabel(row){
 row=row||{};
 const info=traceIdInfo(row);
 const decision=row.decision||row.would_decision||row.message||'decision not reported';
 const provider=row.provider||'provider not reported';
 return info.label+' · '+decision+' · '+provider+' · '+traceTimestamp(row);
}
function sameEvent(a,b){
 if(!a||!b)return false;
 const aReq=a.request_id!==undefined&&a.request_id!==null, bReq=b.request_id!==undefined&&b.request_id!==null;
 if(aReq&&bReq)return String(a.request_id)===String(b.request_id);
 if(a.id!==undefined&&a.id!==null&&b.id!==undefined&&b.id!==null&&String(a.id)===String(b.id))return true;
 return rowKey(a)===rowKey(b);
}
function selectedTraceEvent(){
 if(!traceEvents.length)return traceEventFallback;
 const byKey=traceEvents.find(row=>rowKey(row)===traceSelectedKey);
 if(byKey)return byKey;
 if(traceEventFallback){const match=traceEvents.find(row=>sameEvent(row,traceEventFallback));if(match)return match}
 return traceEventFallback||traceEvents[traceEvents.length-1];
}
async function loadTraceEvents(){
 if(traceEventsLoading&&traceLoadPromise)return traceLoadPromise;
 const epoch=authEpoch, sessionKey=key, seq=++traceRequestSeq;
 traceEventsLoading=true;traceEventsError='';
 const stale=()=>epoch!==authEpoch||key!==sessionKey||seq!==traceRequestSeq;
 const request=(async()=>{
  try{
   let source='traces', data;
   try{
    data=await api('/traces?limit=100');
    if(stale())return false;
   }catch(e){
    if(stale())return false;
    const status=e&&e.status;
    if(status!==404&&status!==405)throw e;
    source='audit';
    data=await api('/audit?limit=100');
    if(stale())return false;
   }
   if(!data||typeof data!=='object'||!Array.isArray(data.events))throw Error('Malformed /'+source+' response: events list missing.');
   const events=data.events.filter(row=>row&&typeof row==='object'&&!Array.isArray(row));
   traceEvents=events.slice();traceEventsLoaded=true;traceSource=source;
   if(traceEventFallback){const match=events.find(row=>sameEvent(row,traceEventFallback));if(match){traceEventFallback=match;traceSelectedKey=rowKey(match)}}
   if(!traceSelectedKey&&events.length)traceSelectedKey=rowKey(events[events.length-1]);
   return true;
  }catch(e){
   if(stale())return false;
   traceEventsError=(e&&e.message)||String(e);traceEventsLoaded=false;traceSource='';
   return false;
  }
 })();
 traceLoadPromise=request;
 try{return await request}finally{
  if(traceLoadPromise===request)traceLoadPromise=null;
  if(!stale())traceEventsLoading=false;
 }
}
function renderRequestTrace(container,row){
 if(!row){element(container,'p','diagnose-empty','Select a trace event to reconstruct its trace.');return}
 const card=element(container,'section','diagnose-card trace-card');
 element(card,'h3',null,'Request trace');
 element(card,'p','diagnose-note','Trace reconstructed from recorded metadata only.');
 const info=traceIdInfo(row);
 if(info.dryRun)element(card,'p','trace-dry-id','Management dry-run trace ('+info.label.replace('management dry-run ','')+'): a trace-only management ID, not a proxied request; no upstream traffic.');
 const restoreState=restoreVerification(row.restore,traceRowBlocked(row));
 element(card,'p','diagnose-restore restore-'+restoreState.state,restoreState.label);
 element(card,'p','trace-explanation',explainDecision(row,info.dryRun));
 renderTraceStages(card,buildTraceStages(row));
 element(card,'p','diagnose-privacy','Privacy: the backend stores no prompt text; this trace uses recorded metadata only.');
}
function renderRequestTraceSection(){
 const section=element(panel,'section','diagnose-section trace-section');
 const head=element(section,'div','diagnose-section-head');
 element(head,'h3',null,'Recent requests');
 element(head,'p','diagnose-note','Pick a recorded request trace and inspect its stages. No new request is sent to a provider.');
 const actions=element(head,'div','diagnose-actions');
 const refreshBtn=element(actions,'button','diagnose-refresh','Refresh trace');
 setAttr(refreshBtn,'type','button');
 refreshBtn.onclick=async()=>{
  const epoch=authEpoch, sessionKey=key;
  traceEventsError='';traceEventsLoaded=false;traceSource='';renderDiagnose();
  await loadTraceEvents();
  if(epoch===authEpoch&&key===sessionKey&&tab===DIAGNOSE_INDEX&&diagnoseMode==='trace'&&view==='console')renderDiagnose();
 };
 if(traceSource==='audit'&&!traceEventsError)element(section,'p','trace-source-note','/traces is unavailable (HTTP 404/405); falling back to events reconstructed from /audit metadata. No new request is sent to a provider.');
 else if(traceSource==='traces'&&!traceEventsError)element(section,'p','trace-source-note','Source: recorded /traces metadata. No new request is sent to a provider.');
 if(traceEventsError)element(section,'p','diagnose-error','Could not load recent trace events: '+traceEventsError);
 if(traceEventsLoading||(!traceEventsLoaded&&!traceEventsError))element(section,'p','diagnose-loading','Loading recent trace events…');
 const ordered=traceEvents.slice().reverse();
 const fallbackMissing=traceEventFallback&&!ordered.some(row=>sameEvent(row,traceEventFallback));
 if(ordered.length||fallbackMissing){
  const picker=element(actions,'span','trace-picker');
  const select=element(picker,'select','trace-select');
  setAttr(select,'aria-label','Recent trace event');
  if(fallbackMissing){
   const option=element(select,'option',null,traceEventLabel(traceEventFallback)+' (from Audit / Live logs)');
   option.value=rowKey(traceEventFallback);
   if(traceSelectedKey===rowKey(traceEventFallback))option.selected=true;
  }
  for(const row of ordered){
   const option=element(select,'option',null,traceEventLabel(row));
   option.value=rowKey(row);
   if(rowKey(row)===traceSelectedKey)option.selected=true;
  }
  select.onchange=()=>{traceSelectedKey=select.value;renderDiagnose()};
  const traceBtn=element(actions,'button','diagnose-trace-selected','Trace selected');
  setAttr(traceBtn,'type','button');
  traceBtn.onclick=()=>{const chosen=selectedTraceEvent();if(chosen){traceSelectedKey=rowKey(chosen);traceEventFallback=chosen}renderDiagnose()};
 }else if(traceEventsLoaded&&!traceEventsError){
  element(section,'p','diagnose-empty','No recent trace events reported.');
 }
 const detail=element(section,'div','trace-detail');
 const selected=selectedTraceEvent();
 if(selected&&!traceEventsLoading)renderRequestTrace(detail,selected);
}
const DOCTOR_CASES=[
 {id:'email',name:'Email address',body:{text:'Customer email: alice.Example@example.com'},display:'Customer email: alice.Example@example.com',sensitive:['alice.Example@example.com'],expectedDetections:['email']},
 {id:'phone',name:'Phone number',body:{text:'Call +48 512 345 678 for support.'},display:'Call +48 512 345 678 for support.',sensitive:['+48 512 345 678'],expectedDetections:['phone']},
 {id:'ip',name:'IPv4 address',body:{text:'Client IP 192.0.2.10 connected.'},display:'Client IP 192.0.2.10 connected.',sensitive:['192.0.2.10'],expectedDetections:['ipv4','ip']},
 {id:'card',name:'Payment card (Luhn)',body:{text:'Card 4111 1111 1111 1111 expires 12/30.'},display:'Card 4111 1111 1111 1111 expires 12/30.',sensitive:['4111 1111 1111 1111','4111111111111111'],expectedDetections:['payment_card','credit_card','card']},
 {id:'iban',name:'IBAN',body:{text:'IBAN PL61 1090 1014 0000 0712 1981 2874'},display:'IBAN PL61 1090 1014 0000 0712 1981 2874',sensitive:['PL61 1090 1014 0000 0712 1981 2874','PL61109010140000071219812874'],expectedDetections:['iban']},
 {id:'pesel',name:'PESEL (Polish PII)',body:{text:'PESEL: 44051401359'},display:'PESEL: 44051401359',sensitive:['44051401359'],expectedDetections:['pesel']},
 {id:'api_key',name:'API key / secret',body:{text:'OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456'},display:'OPENAI_API_KEY=sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456',sensitive:['sk-proj-AbCdEfGhIjKlMnOpQrStUvWxYz123456'],expectedDetections:['openai','api_key','credential','github']},
 {id:'json',name:'JSON / protocol shape',body:{protocol:'chat',model:'gpt-4o',messages:[{role:'user',content:'Email bob@example.com and use sk-proj-ZzYyXxWwVvUuTtSsRrQqPpOoNnMm1234'}]},display:JSON.stringify({protocol:'chat',model:'gpt-4o',messages:[{role:'user',content:'Email bob@example.com and use sk-proj-ZzYyXxWwVvUuTtSsRrQqPpOoNnMm1234'}]},null,2),sensitive:['bob@example.com','sk-proj-ZzYyXxWwVvUuTtSsRrQqPpOoNnMm1234'],expectedDetections:['email','openai','api_key','credential']}
];
function evaluateDoctorCase(test,data){
 const blocked=Boolean(data&&data.blocked);
 const detections=data&&data.detections&&typeof data.detections==='object'?data.detections:{};
 const positive=Object.entries(detections).filter(([,value])=>Number(value)>0);
 const expected=(test.expectedDetections||[]).map(name=>name.toLowerCase());
 const expectedHit=positive.some(([name])=>expected.some(item=>name.toLowerCase().includes(item)||item.includes(name.toLowerCase())));
 const actions=data&&data.actions&&typeof data.actions==='object'?data.actions:{};
 const maskingActions=(Number(actions.masked)||0)+(Number(actions.redacted)||0);
 const maskedPresent=Boolean(data&&data.masked!==undefined&&data.masked!==null);
 const maskedText=typeof (data&&data.masked)==='string'?data.masked:safeJSON(data&&data.masked===undefined?null:data.masked);
 const lowered=maskedText.toLowerCase();
 const leaked=(test.sensitive||[]).filter(value=>lowered.includes(String(value).toLowerCase()));
 if(blocked&&!leaked.length)return {pass:true,reason:'Blocked by policy; no original sensitive value appears in the masked payload.'};
 if(leaked.length)return {pass:false,reason:'Sensitive synthetic value still appears in masked output: '+leaked.join(', ')+'.'};
 if(!maskedPresent)return {pass:false,reason:'The response was not blocked and reported no masked payload.'};
 if(!expectedHit)return {pass:false,reason:'Expected detection not reported: '+(test.expectedDetections||[]).join(', ')+'.'};
 if(maskingActions<=0)return {pass:false,reason:'Expected detection observed, but no masking or redaction action was reported.'};
 return {pass:true,reason:'Expected detection observed, masking/redaction action reported, and sensitive synthetic value is absent from masked output.'};
}
function validDoctorResponse(data){
 if(!data||typeof data!=='object'||Array.isArray(data))return false;
 if(!Array.isArray(data.results))return false;
 return data.results.every(item=>item&&typeof item==='object'&&!Array.isArray(item));
}
function doctorStatus(result){
 const value=String(result&&result.status||'').toLowerCase();
 if(value==='pass'||value==='fail'||value==='skip')return value;
 if(result&&result.skipped===true)return 'skip';
 return result&&result.pass===true?'pass':'fail';
}
function normalizeDoctorResult(item){
 const status=doctorStatus(item);
 const data=item&&item.data&&typeof item.data==='object'&&!Array.isArray(item.data)?item.data:null;
 return {
  id:item&&item.id!==undefined?item.id:'', name:(item&&item.name)||(item&&item.id)||'Doctor case',
  display:item&&item.display!==undefined&&item.display!==null?String(item.display):(data?null:'not reported'),
  data,pass:status==='pass',status,reason:(item&&item.reason)||'',error:(item&&item.error)||'',
  restore:item&&item.restore!==undefined&&item.restore!==null?item.restore:(data&&data.restore),
  trace:item&&item.trace!==undefined&&item.trace!==null?item.trace:(data&&data.trace)
 };
}
function doctorCountsText(value){
 if(!value||typeof value!=='object'||Array.isArray(value))return traceValue(value);
 const entries=['total','passed','failed','skipped'].filter(key=>value[key]!==undefined&&value[key]!==null)
  .map(key=>key+': '+traceValue(value[key]));
 return entries.length?entries.join(', '):'not reported';
}
function doctorSummaryText(results,summary,source){
 if(summary&&typeof summary==='object'&&!Array.isArray(summary)){
  const count=(value,fallback)=>typeof value==='number'&&Number.isFinite(value)&&value>=0?value:fallback;
  const total=count(summary.total,results.length);
  const passed=count(summary.passed,results.filter(result=>doctorStatus(result)==='pass').length);
  const failed=count(summary.failed,results.filter(result=>doctorStatus(result)==='fail').length);
  const skipped=count(summary.skipped,results.filter(result=>doctorStatus(result)==='skip').length);
  const ok=typeof summary.ok==='boolean'?summary.ok:failed===0;
  if(source==='doctor')return passed+' passed / '+failed+' failed / '+skipped+' skipped / '+total+' total · ok: '+(ok?'yes':'no');
 }
 const passed=results.filter(result=>doctorStatus(result)==='pass').length;
 const failed=results.filter(result => doctorStatus(result) === 'fail').length;
 const skipped=results.filter(result=>doctorStatus(result)==='skip').length;
 if(source==='doctor')return passed+' passed / '+failed+' failed / '+skipped+' skipped / '+results.length+' total · ok: '+(failed===0?'yes':'no');
 return passed+' passed / '+failed+' failed / '+results.length+' total';
}
function renderDoctorResult(container,result){
 const status=doctorStatus(result);
 const cls=status==='pass'?'doctor-pass':status==='skip'?'doctor-skip':'doctor-fail';
 const details=element(container,'details','doctor-case '+cls);
 details.open=status!=='pass';
 const summary=element(details,'summary','doctor-case-summary');
 element(summary,'strong',null,status.toUpperCase());
 element(summary,'span',null,' · '+(result.name||result.id||'Doctor case'));
 if(result.error)element(details,'p','doctor-reason','Error: '+result.error);
 else if(result.reason)element(details,'p','doctor-reason',result.reason);
 if(result.data!==undefined&&result.data!==null&&!result.error){
  const data=result.data;
  element(details,'p','diagnose-counts','Detections: '+detectionText(data.detections)+' · Actions: '+actionText(data.actions));
  if(result.display!==undefined&&result.display!==null)renderMaskedDiff(details,result.display,data,{original:'Synthetic input (safe test value)',masked:data.blocked?'Masked (blocked)':'Masked (dry run)'});
  const restore=result.restore!==undefined?result.restore:data.restore;
  const trace=result.trace!==undefined?result.trace:data.trace;
  const detector=data.detector||(trace&&trace.detector);
  const verification=restoreVerification(restore,Boolean(data.blocked));
  element(details,'p','diagnose-restore restore-'+verification.state,verification.label);
  renderTraceStages(details,inspectTraceStages(result.display,data,'text or JSON request body',{restore,trace,detector}));
 }else if(result.display!==undefined&&result.display!==null){
  element(details,'pre','doctor-input',String(result.display));
  if(result.restore!==undefined||result.trace!==undefined){
   const verification=restoreVerification(result.restore,false);
   element(details,'p','diagnose-restore restore-'+verification.state,verification.label);
   renderTraceStages(details,inspectTraceStages(result.display,{},'text or JSON request body',{restore:result.restore,trace:result.trace,detector:undefined}));
  }
 }
}
function renderSelftestSection(){
 const section=element(panel,'section','diagnose-section doctor-section');
 element(section,'h3',null,'Doctor — synthetic dry-run self-test');
 element(section,'p','diagnose-note','Runs safe synthetic cases through POST /doctor (or the labeled local /inspect fallback). Doctor covers dry-run policy and masking only; it does not test upstream forwarding, restore, SSE/WebSocket, retries, cache, or live traffic.');
 const actions=element(section,'div','diagnose-actions');
 const run=element(actions,'button','doctor-run','Run Doctor');
 setAttr(run,'type','button');run.disabled=doctorRunning;
 run.onclick=async()=>{await runDoctor()};
 if(doctorRunning)element(section,'p','diagnose-loading','Running Doctor checks…');
 if(doctorSource==='fallback')element(section,'p','doctor-fallback','Server POST /doctor is unavailable'+(doctorFallbackStatus?' (HTTP '+doctorFallbackStatus+')':' (HTTP 404/405)')+'; showing the labeled local fallback suite through POST /inspect.');
 else if(doctorSource==='doctor')element(section,'p','doctor-source','Source: POST /doctor (server-side synthetic self-test).');
 if(doctorError)element(section,'p','diagnose-error','Doctor error: '+doctorError);
 if(doctorScope)element(section,'p','doctor-scope','Doctor scope: '+doctorScope);
 if(doctorTrace&&doctorSource==='doctor'){
  const traceCard=element(section,'div','diagnose-card doctor-trace');
  element(traceCard,'h4',null,'Doctor aggregate trace');
  renderTraceStages(traceCard,[{title:'Aggregate trace',rows:[
   ['dry_run',traceValue(doctorTrace.dry_run)],['mode',traceValue(doctorTrace.mode)],
   ['stages',stagesText(doctorTrace.stages)],['detector',detectorText(doctorTrace.detector)],
   ['doctor',doctorCountsText(doctorTrace.doctor)]
  ]}]);
 }
 const results=element(section,'div','doctor-results');
 if(doctorResults.length){
  element(results,'p','doctor-summary',doctorSummaryText(doctorResults,doctorSummary,doctorSource));
  for(const result of doctorResults)renderDoctorResult(results,result);
 }else if(!doctorRunning&&!doctorError){
  element(results,'p','diagnose-empty','No Doctor checks run yet. All cases use synthetic safe values; no prompt text is stored.');
 }
 element(section,'p','diagnose-privacy','Privacy: Doctor uses synthetic values only, sends nothing upstream, and stores no prompt text. /doctor and /inspect are dry runs.');
}
async function runDoctor(){
 if(doctorRunning)return;
 const epoch=authEpoch, sessionKey=key, seq=++doctorSeq;
 const stale=()=>epoch!==authEpoch||key!==sessionKey||seq!==doctorSeq;
 doctorRunning=true;doctorError='';doctorResults=[];doctorSource='';doctorSummary=null;doctorScope='';doctorTrace=null;doctorUnsupported=false;doctorFallbackStatus='';
 renderDiagnose();
 let fallbackStatus='';
 try{
  const data=await api('/doctor','POST',{});
  if(stale())return;
  if(!validDoctorResponse(data))throw Object.assign(Error('Malformed /doctor response: results list missing.'),{noFallback:true});
  doctorResults=data.results.map(normalizeDoctorResult);
  doctorSummary=data.summary&&typeof data.summary==='object'&&!Array.isArray(data.summary)?data.summary:null;
  doctorScope=typeof data.scope==='string'?data.scope:'';
  doctorTrace=data.trace&&typeof data.trace==='object'&&!Array.isArray(data.trace)?data.trace:null;
  doctorSource='doctor';
 }catch(e){
  if(stale())return;
  const status=e&&e.status;
  if(!e.noFallback&&(status===404||status===405))fallbackStatus=String(status);
  else{
   doctorRunning=false;doctorError=(e&&e.message)||String(e);
   if(tab===DIAGNOSE_INDEX&&diagnoseMode==='selftest'&&view==='console')renderDiagnose();
   return;
  }
 }
 if(fallbackStatus){
  doctorSource='fallback';doctorFallbackStatus=fallbackStatus;
  const collected=[];
  for(const test of DOCTOR_CASES){
   try{
    const data=await api('/inspect','POST',test.body);
    if(stale())return;
    if(!validInspectResult(data))throw Error('Malformed /inspect response.');
    const verdict=evaluateDoctorCase(test,data);
    collected.push({id:test.id,name:test.name,display:test.display,data,pass:verdict.pass,status:verdict.pass?'pass':'fail',reason:verdict.reason,error:'',restore:data.restore,trace:data.trace});
   }catch(e){
    if(stale())return;
    const status=e&&e.status;
    if(!collected.length&&(status===404||status===405)){
     doctorUnsupported=true;doctorError='Doctor is unsupported: POST /doctor and POST /inspect are unavailable (HTTP 404/405).';
     doctorResults=[];doctorRunning=false;
     if(tab===DIAGNOSE_INDEX&&diagnoseMode==='selftest'&&view==='console')renderDiagnose();
     return;
    }
    const message=(e&&e.message)||String(e);
    collected.push({id:test.id,name:test.name,display:test.display,pass:false,status:'fail',error:message,reason:message});
   }
   doctorResults=collected.slice();
  }
  if(stale())return;
  doctorResults=collected.slice();
 }
 if(stale())return;
 doctorRunning=false;
 if(tab===DIAGNOSE_INDEX&&diagnoseMode==='selftest'&&view==='console')renderDiagnose();
}
function renderDiagnose(){
 panel.replaceChildren();
 const head=element(panel,'div','diagnose-head');
 const title=element(head,'div','diagnose-title');
 element(title,'h2',null,'Diagnose');
 element(title,'small',null,'Self-test masking checks or trace recorded requests. Dry-run tracing sends nothing upstream.');
 const modes=element(panel,'div','diagnose-modes');
 const addMode=(label,mode)=>{
  const button=element(modes,'button','diagnose-mode'+(diagnoseMode===mode?' active':''),label);
  setAttr(button,'type','button');setAttr(button,'aria-pressed',diagnoseMode===mode?'true':'false');
  button.onclick=async()=>{
   if(diagnoseMode!==mode){
    const epoch=authEpoch, sessionKey=key;
    diagnoseMode=mode;renderDiagnose();
    if(mode==='trace'&&!traceEventsLoaded){
     await loadTraceEvents();
     if(epoch===authEpoch&&key===sessionKey&&tab===DIAGNOSE_INDEX&&diagnoseMode==='trace'&&view==='console')renderDiagnose();
    }
   }else renderDiagnose();
  };
 };
 addMode('Self-test','selftest');addMode('Request trace','trace');
 if(diagnoseMode==='trace'){
  renderRequestTraceSection();
  renderDryRunSection();
 }else renderSelftestSection();
}
const openRows=new Set();
function rowKey(row){
 if(row.request_id!==undefined&&row.request_id!==null)return 'req:'+row.request_id;
 if(row.id!==undefined&&row.id!==null)return 'id:'+row.id;
 return JSON.stringify(row);
}
function eventDate(row){return new Date(row.timestamp??(row.first_seen*1000))}
const SETTINGS_GROUPS=[
 {title:'General',fields:[
  {key:'enforcement',label:'Enforcement',kind:'select',options:[['enforce','Enforce'],['shadow','Shadow'],['passthrough','Passthrough']],hint:'Applies immediately.',info:'Controls how detected sensitive data is handled. enforce: block, mask, redact or route sensitive traffic. shadow: forward original traffic unchanged while recording the would-be decision. passthrough: forward requests without inspection.'},
  {key:'browser.session_timeout_minutes',label:'Session timeout (min)',kind:'number',min:0,max:15,scope:'browser',read:()=>idleMinutes,write:setIdleMinutes,hint:'Browser only · 0 = never sign out.',info:'Idle sign-out timeout for this browser tab session. Allowed: integer 0–15 minutes; 0 disables automatic sign-out. Stored in browser localStorage, not in CAMOAI_CONFIG.'},
  {key:'browser.theme',label:'Theme',kind:'select',options:[['system','System'],['light','Light'],['dark','Dark']],scope:'browser',read:themePreference,write:applyThemePreference,hint:'Browser only · System follows the OS preference.',info:'Dashboard color theme preference. system follows the OS dark-mode setting; light and dark force the theme. Stored in browser localStorage, not in CAMOAI_CONFIG.'},
  {key:'browser.default_view',label:'Default view',kind:'select',options:[['last','Last used'],['dashboard','Dashboard'],['console','Local console'],['settings','Settings']],scope:'browser',read:()=>startView,write:applyStartView,hint:'Browser only · Last keeps the previous view.',info:'View opened when the dashboard loads. last restores the last used view; dashboard, console or settings always starts on that view. Stored in browser localStorage, not in CAMOAI_CONFIG.'},
  {key:'browser.auto_refresh_ms',label:'Default auto-refresh',kind:'select',options:[['0','Off'],['1000','Every 1 s'],['2000','Every 2 s'],['5000','Every 5 s'],['10000','Every 10 s'],['30000','Every 30 s']],scope:'browser',read:()=>refreshMs,write:applyRefreshMs,hint:'Browser only · Applies immediately.',info:'Default auto-refresh interval for dashboard status and live lists. off disables scheduled refresh. Stored in browser localStorage, not in CAMOAI_CONFIG.'},
  {key:'browser.page_size',label:'List page size',kind:'select',options:[['10','10'],['25','25'],['50','50'],['100','100'],['250','250']],scope:'browser',read:()=>pageSize,write:applyPageSize,hint:'Browser only · Applies immediately.',info:'Number of rows requested per page for list views. Stored in browser localStorage, not in CAMOAI_CONFIG.'}
 ]},
 {title:'Server',fields:[
  {key:'server.host',label:'Server host',kind:'text',placeholder:'127.0.0.1',hint:'IPv4 address. Restart required.',info:'IPv4 address the HTTP listener binds to. Default 127.0.0.1 keeps it loopback-only; 0.0.0.0 listens on all interfaces. Restart required.'},
  {key:'server.port',label:'Server port',kind:'number',min:0,max:65535,hint:'Restart required.'},
  {key:'server.workers',label:'Server workers',kind:'number',min:1,max:256,hint:'Restart required.',info:'Number of HTTP worker threads and connection slots. Allowed: integer 1–256. Restart required.'},
  {key:'server.max_connections',label:'Max connections',kind:'number',min:1,max:1024,hint:'Restart required.',info:'Maximum accepted local connections before overload rejection. Allowed: integer 1–1024. Restart required.'},
  {key:'server.stream_workers',label:'Stream workers',kind:'number',min:1,max:64,hint:'Restart required.',info:'Dedicated I/O workers for long-lived SSE streams. Allowed: integer 1–64. Restart required.'},
  {key:'server.max_concurrent_requests',label:'Max concurrent requests',kind:'number',min:1,max:256,hint:'Restart required. Cannot exceed Server workers.',info:'Shared processing slots for routed requests. Allowed: integer 1–256, capped at Server workers. Restart required.'},
  {key:'server.max_header_bytes',label:'Max header bytes',kind:'number',min:1,max:1048576,hint:'Restart required.',info:'Maximum size of request headers in bytes. Allowed: integer 1–1048576. Restart required.'},
  {key:'server.max_request_bytes',label:'Max request bytes',kind:'number',min:1,max:268435456,hint:'Restart required.',info:'Maximum compressed and decoded request body size in bytes. Allowed: integer 1–268435456. Restart required.'},
  {key:'server.max_response_bytes',label:'Max response bytes',kind:'number',min:1,max:268435456,hint:'Restart required.',info:'Maximum buffered upstream JSON response size in bytes. Allowed: integer 1–268435456. Restart required.'},
  {key:'server.max_sse_event_bytes',label:'Max SSE event bytes',kind:'number',min:1,max:268435456,hint:'Restart required.',info:'Maximum SSE line and event size in bytes. Allowed: integer 1–268435456. Restart required.'},
  {key:'server.keep_alive_timeout_seconds',label:'Keep-alive timeout (s)',kind:'number',min:1,max:3600,hint:'Restart required.',info:'Idle timeout for an open keep-alive connection before it is closed, in seconds. Allowed: integer 1–3600. Restart required.'},
  {key:'server.keep_alive_max_requests',label:'Keep-alive max requests',kind:'number',min:0,max:10000,hint:'0 = unlimited. Restart required.',info:'Maximum requests served on one keep-alive connection before closing it. Allowed: integer 0–10000; 0 means unlimited. Restart required.'},
  {key:'server.upstream_max_attempts',label:'Upstream max attempts',kind:'number',min:1,max:8,hint:'Restart required.',info:'Maximum upstream attempts for retryable failures, including the first attempt. Allowed: integer 1–8. Restart required.'},
  {key:'server.upstream_retry_backoff_ms',label:'Upstream retry backoff (ms)',kind:'number',min:0,max:10000,hint:'Restart required. Doubles each retry.',info:'Base delay before the first upstream retry, in milliseconds; each following retry doubles it. Allowed: integer 0–10000; 0 disables the delay. Restart required.'},
  {key:'server.shutdown_grace_seconds',label:'Shutdown grace (s)',kind:'number',min:0,max:600,hint:'Restart required.',info:'Seconds to let in-flight requests finish after a shutdown signal before forcing exit. Allowed: integer 0–600; 0 stops immediately. Restart required.'},
  {key:'server.overload_retry_after_seconds',label:'Overload Retry-After (s)',kind:'number',min:0,max:3600,hint:'0 disables the header. Restart required.',info:'Value of the Retry-After header returned with overload HTTP 503 responses. Allowed: integer 0–3600; 0 omits the header. Restart required.'}
 ]},
 {title:'Timeouts',fields:[
  {key:'server.upstream_timeout_seconds',label:'Upstream timeout (s)',kind:'number',min:1,max:86400,hint:'Restart required.',info:'Timeout for each upstream transfer attempt in seconds. Allowed: integer 1–86400. Restart required.'},
  {key:'server.connect_timeout_seconds',label:'Connect timeout (s)',kind:'number',min:1,max:86400,hint:'Restart required. Cannot exceed Upstream timeout.',info:'Timeout for connecting to an upstream provider in seconds. Allowed: integer 1–86400, capped at Upstream timeout. Restart required.'},
  {key:'server.client_timeout_seconds',label:'Client timeout (s)',kind:'number',min:1,max:86400,hint:'Restart required.',info:'Read and write timeout for local clients in seconds. Allowed: integer 1–86400. Restart required.'}
 ]},
 {title:'Cache',fields:[
  {key:'cache.enabled',label:'Cache',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Enable the in-memory detection cache. Enabled: cache detector results; Disabled: scan every request. Reloaded without restart.'},
  {key:'cache.negative_caching',label:'Negative caching',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Cache scans that completed with no sensitive matches. Enabled: no-match results are cached; Disabled: empty results are recomputed. Reloaded without restart.'},
  {key:'cache.single_flight',label:'Single-flight coalescing',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Coalesce concurrent identical scans. Enabled: one computation is shared by all waiting requests; Disabled: each request computes independently. Reloaded without restart.'},
  {key:'cache.max_memory_mb',label:'Cache memory (MB)',kind:'number',min:1,max:65536,info:'Estimated memory budget for cached entries in MB, including index overhead. Allowed: integer 1–65536. Reloaded without restart.'},
  {key:'cache.max_entries',label:'Cache max entries',kind:'number',min:1,max:10000000,info:'Maximum total number of cached entries, divided across shards. Allowed: integer 1–10000000. Reloaded without restart.'},
  {key:'cache.shards',label:'Cache shards',kind:'number',min:1,max:1024,hint:'Capped at Cache max entries.',info:'Number of independently locked cache partitions; more shards reduce contention. Allowed: integer 1–1024, capped at Cache max entries. Reloaded without restart.'},
  {key:'cache.ttl_seconds',label:'Cache TTL (s)',kind:'number',min:1,max:31536000,info:'How long a cache entry remains valid, in seconds. Allowed: integer 1–31536000. Reloaded without restart.'},
  {key:'cache.min_fragment_bytes',label:'Cache min fragment bytes',kind:'number',min:0,max:268435456,info:'Minimum fragment size admitted to regex scanning cache; NER fields are cached regardless. Allowed: integer 0–268435456. Reloaded without restart.'},
  {key:'cache.strategy',label:'Cache strategy',kind:'select',options:[['lru','LRU']],info:'Cache eviction strategy. Only lru is supported. Reloaded without restart.'},
  {key:'cache.detectors.regex',label:'Cache regex detections',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Cache regex detections. Enabled: regex results are reused; Disabled: regex detectors run on every request. Reloaded without restart.'},
  {key:'cache.detectors.ner',label:'Cache NER detections',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Cache NER detections. Enabled: NER results are reused; Disabled: NER detectors run on every request. Reloaded without restart.'}
 ]},
 {title:'Parallelism',fields:[
  {key:'parallelism.mode',label:'Parallelism mode',kind:'select',options:[['adaptive','Adaptive'],['fixed','Fixed'],['disabled','Disabled']],hint:'Restart required.',info:'How detector work is shared across workers. adaptive: distribute work using the byte threshold; fixed: distribute work without the threshold (requires Work stealing); disabled: scan serially in one worker per request. Restart required.'},
  {key:'parallelism.max_workers_per_request',label:'Max workers per request',kind:'number',min:1,max:256,hint:'Restart required. Cannot exceed Server workers.',info:'Maximum workers that may process one request, including its owner. Allowed: integer 1–256, capped at Server workers. Restart required.'},
  {key:'parallelism.work_stealing',label:'Work stealing',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],hint:'Restart required.',info:'Allow idle workers to take tasks from another request. Enabled: workers help other requests; Disabled: workers only process their own request (fixed mode requires Enabled). Restart required.'},
  {key:'parallelism.reserved_workers',label:'Reserved workers',kind:'number',min:0,max:255,hint:'Restart required. Must be below Server workers.',info:'Workers kept available for accepting and serving HTTP requests. Allowed: integer 0–255, must be below Server workers. Restart required.'},
  {key:'parallelism.parallel_strategy',label:'Parallel strategy',kind:'select',options:[['serial','Serial'],['lpt','LPT'],['adaptive','Adaptive']],hint:'Restart required.',info:'Order and balancing of detector execution. serial: preserve alphabetical detector order, count-based shards and in-order dispatch. lpt: run highest-cost detectors and shards first and balance cost across workers. adaptive: measure detector time in per-detector shards and rebalance at runtime using EMA weights, hysteresis and cooldowns (cold start uses lpt). Restart required.'},
  {key:'parallelism.min_parallel_bytes',label:'Min parallel bytes',kind:'number',min:0,max:268435456,hint:'Restart required.',info:'Adaptive scheduling threshold in bytes. Work is shared only for payloads above this size. Restart required.'},
  {key:'parallelism.parallel_ner',label:'Parallel NER',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],hint:'Restart required.',info:'Distribute NER windows across workers. Enabled: NER windows may run on parallel workers; Disabled: NER runs within the owning worker. Restart required.'},
  {key:'parallelism.parallel_regex',label:'Parallel regex',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],hint:'Restart required.',info:'Distribute independent regex expressions, including sharded built-in detector groups. Enabled: regex work is shared across workers; Disabled: regex runs in one worker. Restart required.'}
 ]},
 {title:'Management',fields:[
  {key:'management.logs',label:'Management logs',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],hint:'Restart required.',info:'Retain request logs in memory for the dashboard console. Enabled: keep recent request events; Disabled: do not retain them. Restart required.'},
  {key:'management.audit',label:'Management audit',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],hint:'Restart required.',info:'Retain privacy audit decisions in memory for the dashboard. Enabled: keep audit records; Disabled: do not store them. Restart required.'},
  {key:'management.include_timings',label:'Include timings',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],hint:'Restart required.',info:'Include duration, processing, upstream attempt and retry/backoff timing fields in records. Enabled: include timings; Disabled: omit them. Restart required.'},
  {key:'management.log_console',label:'Management log console',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],hint:'Restart required.',info:'Write one JSON metadata log line per routed request to stderr. Enabled: log to stderr; Disabled: no stderr output. Restart required.'},
  {key:'management.level',label:'Management log level',kind:'select',options:[['info','Info'],['warn','Warning']],hint:'Restart required.',info:'Minimum log level for console/file output and in-memory history. info: include informational events and warnings; warn: only warnings. Restart required.'},
  {key:'management.log_file',label:'Log file path',kind:'text',placeholder:'/absolute/path/camoai.log',hint:'Absolute path or empty. Restart required.',info:'Absolute path to a private JSON log file. Empty disables file logging. The parent directory must be writable; log bytes and retention control rotation. Restart required.'},
  {key:'management.enabled',label:'Management enabled',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],hint:'Restart required.',info:'Enable authenticated management endpoints. Enabled: dashboard, logs and audit endpoints are served; Disabled: management endpoints are unavailable. Restart required.'},
  {key:'management.dashboard',label:'Management dashboard',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],hint:'Restart required. Requires Management enabled.',info:'Serve the local browser dashboard and protect metrics. Enabled: dashboard is served when management is enabled; Disabled: dashboard is unavailable. Restart required.'},
  {key:'management.include_detection_counts',label:'Include detection counts',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],hint:'Restart required.',info:'Include detector counts in audit records. Enabled: per-detector counts are stored; Disabled: counts are omitted. Restart required.'},
  {key:'management.buffer_size',label:'Buffer size',kind:'number',min:1,max:100000,hint:'Restart required.',info:'Retained log and audit entry capacity. Allowed: integer 1–100000. Restart required.'},
  {key:'management.retention_minutes',label:'Retention minutes',kind:'number',min:1,max:10080,hint:'Restart required.',info:'Retention window for in-memory records in minutes. Allowed: integer 1–10080. Restart required.'},
  {key:'management.max_streams',label:'Max streams',kind:'number',min:1,max:32,hint:'Restart required.',info:'Maximum live management and discovery streams. Allowed: integer 1–32. Restart required.'},
  {key:'management.log_queue',label:'Log queue',kind:'number',min:1,max:100000,hint:'Restart required.',info:'Bounded asynchronous log queue length. Allowed: integer 1–100000. Restart required.'},
  {key:'management.log_bytes',label:'Log bytes',kind:'number',min:1,max:1073741824,hint:'Restart required. Minimum 1024 when log file is set.',info:'Log rotation size threshold in bytes; at least 1024 when a log file is configured. Allowed: integer 1–1073741824. Restart required.'},
  {key:'management.log_retention',label:'Log retention',kind:'number',min:1,max:100,hint:'Restart required.',info:'Number of rotated log archives to retain. Allowed: integer 1–100. Restart required.'}
 ]},
 {title:'Routing',fields:[
  {key:'default_provider',label:'Default provider',kind:'text',info:'Provider alias for /v1/chat/completions. Empty uses the built-in default route.'},
  {key:'sensitive_provider',label:'Sensitive provider',kind:'text',info:'Provider alias for requests that masked or redacted detected PII; clean requests use the normal route.'},
  {key:'sensitive_mode',label:'Sensitive mode',kind:'select',options:[['mask','Mask'],['route','Route']],info:'How sensitive requests are sent to sensitive_provider: mask detected PII before forwarding (default) or route the raw request without masking or response restoration.'},
  {key:'fallback_provider',label:'Fallback provider',kind:'text',info:'Provider alias used for omitted responses and messages mappings.'},
  {key:'responses',label:'Responses provider',kind:'text',info:'Provider alias for /v1/responses routes.'},
  {key:'messages',label:'Messages provider',kind:'text',info:'Provider alias for /v1/messages routes.'},
  {key:'gemini',label:'Gemini provider',kind:'text',info:'Provider alias for Gemini routes.'},
  {key:'codex_models',label:'Codex models',kind:'json',hint:'JSON array of objects with a slug field.',info:'Local Codex model catalog metadata. JSON array; each entry needs a slug string.'},
  {key:'disabled',label:'Disabled detectors',kind:'json',hint:'JSON array of detector names.',info:'Built-in detector names to disable. JSON array of strings.'}
 ]},
 {title:'Pseudonyms & Restore',fields:[
  {key:'pseudonyms.enabled',label:'Pseudonyms enabled',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],hint:'Restart required.',info:'Use stable HMAC pseudonyms (default true). Enabled: repeated values map to stable tokens; Disabled: fresh per-request tokens. Restart required.'},
  {key:'restore.text',label:'Restore text',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Restore tokens in text fields. Enabled: response text tokens are reverted to original values; Disabled: tokens remain.'},
  {key:'restore.arguments',label:'Restore arguments',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Restore tokens in tool arguments. Enabled: tokenized tool arguments are reverted; Disabled: tokens remain.'},
  {key:'restore.tools',label:'Restore tools',kind:'json',hint:'JSON object mapping tool name to true/false.',info:'Per-tool argument restoration switch. JSON object of tool name to boolean.'},
  {key:'restore.fields',label:'Restore fields',kind:'json',hint:'JSON object mapping tool name to an object of field name to true/false.',info:'Per-tool, per-field restoration switches. JSON object of tool name to field-to-boolean object.'}
 ]},
 {title:'Privacy',fields:[
  {key:'privacy.unknown_fields',label:'Unknown fields',kind:'select',options:[['inspect','Inspect'],['reject','Reject']],info:'Inspect unknown fields recursively (inspect) or reject them with HTTP 400 (reject).'},
  {key:'privacy.profile',label:'Privacy profile',kind:'select',options:[['balanced','Balanced'],['strict','Strict'],['maximum','Maximum']],info:'Default NER action policy for direct and indirect identifiers; explicit ner.actions and ner.default_action override it. balanced: standard policy; strict: stricter policy; maximum: most restrictive policy.'},
  {key:'privacy.media',label:'Media handling',kind:'select',options:[['inspect','Inspect'],['reject','Reject'],['strip','Strip']],info:'Handling for multimodal media parts. inspect: pass media after textual metadata and payload redaction, strip media when sensitive content cannot be rewritten; reject: return HTTP 400; strip: remove all media parts.'},
  {key:'privacy.repeated_mentions',label:'Repeated mentions',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Reuse high-confidence entity matches within one request across fields and repeated tool results. Enabled: reuse matches; Disabled: detect each mention independently.'},
  {key:'privacy.relax_strict_detection',label:'Relax strict detection',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Mask checksum-shaped identifier candidates even when checksum validation fails. Enabled: mask shape-only candidates; Disabled: flag them for review and leave text unchanged.'},
  {key:'privacy.ocr.command',label:'OCR command',kind:'json',hint:'JSON array of command arguments; include {input}.',info:'OCR argument array; at least one argument must contain the {input} temporary file placeholder. Executed without a shell. Required whenever OCR settings are used.'},
  {key:'privacy.ocr.timeout_ms',label:'OCR timeout (ms)',kind:'number',min:100,max:60000,info:'OCR process timeout in milliseconds. Allowed: integer 100–60000.'},
  {key:'privacy.ocr.max_output_bytes',label:'OCR max output bytes',kind:'number',min:1,max:16777216,info:'Maximum OCR stdout bytes accepted before removing raster media fail-closed. Allowed: integer 1–16777216.'}
 ]},
 {title:'Entropy & Discovery',fields:[
  {key:'entropy.enabled',label:'Entropy detection',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Enable the Shannon entropy heuristic for mixed-case ASCII tokens. Enabled: scan tokens; Disabled: skip entropy detection.'},
  {key:'entropy.min_bits',label:'Entropy min bits',kind:'float',step:'any',min:0,max:6.1,exclusiveMin:true,info:'Minimum Shannon entropy in bits per character. Must be greater than 0 and at most 6.1.'},
  {key:'entropy.min_length',label:'Entropy min length',kind:'number',min:1,max:256,info:'Minimum token length for entropy scanning. Allowed: integer 1–256.'},
  {key:'discovery.enabled',label:'Discovery enabled',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Enable Discovery endpoints and asynchronous sampling. Enabled: sample outbound requests; Disabled: discovery is off.'},
  {key:'discovery.workers',label:'Discovery workers',kind:'number',min:1,max:8,info:'Parallel discovery scan workers; defaults to up to two background threads. Allowed: integer 1–8.'},
  {key:'discovery.mode',label:'Discovery mode',kind:'select',options:[['observe','Observe']],hint:'Only observe is supported.',info:'Discovery operating mode. observe: record masked request findings without modification.'},
  {key:'discovery.store_raw_values',label:'Store raw values',kind:'boolean',options:[['false','False (never stored)']],hint:'Always false; raw values are never stored.',info:'Raw values are never stored; this must remain false.'},
  {key:'discovery.max_findings',label:'Discovery max findings',kind:'number',min:1,max:100000,info:'Maximum unique findings retained. Allowed: integer 1–100000.'},
  {key:'discovery.max_queue_size',label:'Discovery max queue',kind:'number',min:1,max:4096,info:'Maximum queued masked requests. Allowed: integer 1–4096.'},
  {key:'discovery.retention_seconds',label:'Discovery retention (s)',kind:'number',min:1,max:2592000,info:'Finding retention in seconds. Allowed: integer 1–2592000.'},
  {key:'discovery.sampling_rate',label:'Discovery sampling rate',kind:'float',step:'any',min:0,max:1,exclusiveMin:true,info:'Outbound request sampling rate. Must be greater than 0 and at most 1.'},
  {key:'discovery.min_bits',label:'Discovery min bits',kind:'float',step:'any',min:0,max:6.1,exclusiveMin:true,info:'Entropy threshold for discovery. Must be greater than 0 and at most 6.1.'},
  {key:'discovery.min_length',label:'Discovery min length',kind:'number',min:1,max:256,info:'Minimum entropy token length for discovery. Allowed: integer 1–256.'},
  {key:'discovery.detectors',label:'Discovery detectors',kind:'json',hint:'JSON array: personal_names, national_ids, bank_accounts, internal_ips, unknown_credentials, email, entropy.',info:'Enabled discovery detector names. Defaults to all built-in discovery detectors. JSON array of names.'},
  {key:'discovery.candidate_patterns',label:'Discovery candidate patterns',kind:'json',hint:'JSON object mapping pattern name to RE2 pattern.',info:'Candidate RE2 patterns (up to 2048 UTF-8 bytes each) evaluated without activation. JSON object.'}
 ]},
 {title:'Jobs & Notifications',fields:[
  {key:'jobs.enabled',label:'Background jobs enabled',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Enable background Responses jobs. Enabled: jobs are stored; Disabled: background jobs are unavailable.'},
  {key:'jobs.ttl_seconds',label:'Job TTL (s)',kind:'number',min:1,max:86400,info:'Job mapping lifetime in seconds. Allowed: integer 1–86400.'},
  {key:'jobs.capacity',label:'Job capacity',kind:'number',min:1,max:1024,info:'Maximum stored job mappings. Allowed: integer 1–1024.'},
  {key:'notifications.enabled',label:'Notifications enabled',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Enable rate-limited local policy and detector notifications. Enabled: send notifications; Disabled: suppress them.'},
  {key:'notifications.target',label:'Notification target',kind:'select',options:[['stderr','Stderr'],['syslog','Syslog']],info:'Notification sink. stderr: write to stderr; syslog: send to the local syslog service.'},
  {key:'notifications.interval_seconds',label:'Notification interval (s)',kind:'number',min:1,max:86400,info:'Minimum interval per notification kind in seconds. Allowed: integer 1–86400.'}
 ]},
 {title:'Encoded & Credentials',fields:[
  {key:'encoded.enabled',label:'Encoded guard enabled',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Enable recursive base64, percent and JSON inspection. Enabled: decode and inspect nested content; Disabled: skip encoded content.'},
  {key:'encoded.max_depth',label:'Encoded max depth',kind:'number',min:1,max:6,info:'Maximum decoding depth. Allowed: integer 1–6.'},
  {key:'encoded.max_decoded_bytes',label:'Encoded max decoded bytes',kind:'number',min:1,max:16777216,info:'Decoded byte budget per request. Allowed: integer 1–16777216.'},
  {key:'credentials.fields',label:'Credential fields',kind:'json',nullable:true,hint:'JSON array of field names. Leave empty or use Restore default for the built-in list.',info:'Exact case-insensitive credential field names, replacing the default list. JSON array of 1–256 names; empty restores the built-in default list.'},
  {key:'credentials.additional_fields',label:'Credential additional fields',kind:'json',hint:'JSON array of field names.',info:'Additional credential field names appended to the defaults. JSON array of 1–256 names.'},
  {key:'credentials.action',label:'Credential action',kind:'select',options:[['mask','Mask'],['redact','Redact'],['block','Block'],['flag','Flag']],info:'Action for context-detected credential values. mask: replace with reversible token; redact: remove value; block: reject request; flag: record detection without changing text.'},
  {key:'credentials.min_length',label:'Credential min length',kind:'number',min:1,max:256,info:'Minimum value length for a credential field match. Allowed: integer 1–256.'}
 ]},
 {title:'JSON Context',fields:[
  {key:'json_context.enabled',label:'JSON context enabled',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Enable JSON-context field detection. Enabled: inspect named fields and paths; Disabled: clears the fields.'},
  {key:'json_context.fields',label:'JSON context fields',kind:'json',hint:'JSON object mapping field group to aliases/paths/action.',info:'Named field groups replacing the default date_of_birth/address policy. JSON object.'},
  {key:'json_context.additional_fields',label:'JSON context additional fields',kind:'json',hint:'JSON object mapping field group to aliases/paths/action.',info:'Field groups appended to or merged with the defaults or configured fields. JSON object.'}
 ]},
 {title:'Rules & Allowlist',fields:[
  {key:'patterns',label:'Custom patterns',kind:'json',hint:'JSON object mapping pattern name to rule.',info:'Named custom regex, literal or source rules. JSON object of rule entries.'},
  {key:'project_rules',label:'Project rules',kind:'json',hint:'JSON object mapping scope name to rules.',info:'Named project rule maps selected with /projects/<name>. JSON object.'},
  {key:'provider_rules',label:'Provider rules',kind:'json',hint:'JSON object mapping scope name to rules.',info:'Provider-scoped rule maps. JSON object.'},
  {key:'application_rules',label:'Application rules',kind:'json',hint:'JSON object mapping scope name to rules.',info:'Application-scoped rule maps selected with /apps/<name>. JSON object.'},
  {key:'builtin_actions',label:'Builtin actions',kind:'json',hint:'JSON object mapping built-in detector name to action.',info:'Per-built-in action overrides. secret built-ins default to redact, email/PII to mask. flag records detections without changing text.'},
  {key:'allowlist.builtin',label:'Allowlist builtin',kind:'json',hint:'JSON object mapping detector name to array of values.',info:'Allowlisted built-in matches. JSON object of detector name to string array.'},
  {key:'allowlist.custom',label:'Allowlist custom',kind:'json',hint:'JSON object mapping pattern name to array of values.',info:'Allowlisted custom matches. JSON object of pattern name to string array.'}
 ]},
 {title:'NER',fields:[
  {key:'ner.model',label:'NER model',kind:'text',info:'ONNX or Core ML model path relative to configuration.'},
  {key:'ner.fallback_model',label:'Fallback model',kind:'text',info:'Optional ONNX CPU fallback model path relative to configuration.'},
  {key:'ner.backend',label:'NER backend',kind:'select',options:[['auto','Auto'],['ane','ANE'],['cpu','CPU']],info:'Inference backend preference. auto: prefers Core ML ANE on macOS and falls back to CPU; ane: prefers ANE with CPU fallback; cpu: forces CPU.'},
  {key:'ner.vocab',label:'NER vocab',kind:'text',info:'WordPiece vocabulary path.'},
  {key:'ner.config',label:'NER config',kind:'text',info:'Model metadata JSON path providing model_type and id2label.'},
  {key:'ner.tokenizer',label:'NER tokenizer',kind:'json',hint:'JSON string path or tokenizer object.',info:'Tokenizer configuration. JSON string path or object with type and vocab/path/file.'},
  {key:'ner.architecture',label:'NER architecture',kind:'select',options:[['token_classification','token_classification'],['bert','bert'],['bert_token_classification','bert_token_classification'],['xlmr','xlmr'],['xlm-r','xlm-r'],['xlm-roberta','xlm-roberta'],['roberta','roberta'],['deberta','deberta'],['deberta-v2','deberta-v2'],['openai_privacy_filter','openai_privacy_filter']],info:'Tokenizer-classification architecture compatibility family.'},
  {key:'ner.labels',label:'NER labels',kind:'json',hint:'JSON array of labels or contiguous id-to-label object.',info:'Explicit ordered token labels (array or contiguous id map), overriding id2label metadata.'},
  {key:'ner.inputs',label:'NER inputs',kind:'json',hint:'JSON object mapping input_ids/attention_mask/token_type_ids to ONNX tensor names.',info:'Optional role-to-tensor mapping for ONNX model inputs. JSON object.'},
  {key:'ner.output',label:'NER output',kind:'text',info:'ONNX logits output tensor name; defaults to the first output.'},
  {key:'ner.outputs',label:'NER outputs',kind:'json',hint:'JSON object mapping output role to tensor name.',info:'Named ONNX output mapping. JSON object.'},
  {key:'ner.threshold',label:'NER threshold',kind:'float',step:'any',min:0,max:1,info:'Default per-token confidence threshold. Allowed: number 0–1.'},
  {key:'ner.max_tokens',label:'NER max tokens',kind:'number',min:8,max:512,info:'Token window size including special tokens. Allowed: integer 8–512.'},
  {key:'ner.intra_op_threads',label:'NER intra-op threads',kind:'number',min:1,max:64,info:'ONNX intra-op threads for local NER inference; defaults to up to four. Allowed: integer 1–64.'},
  {key:'ner.default_action',label:'NER default action',kind:'select',options:[['allow','Allow'],['mask','Mask'],['redact','Redact'],['block','Block']],info:'Action for unlisted entity classes. allow: leave text; mask: reversible token; redact: remove value; block: reject request.'},
  {key:'ner.actions',label:'NER actions',kind:'json',hint:'JSON object mapping category name to action.',info:'Per-category NER actions. JSON object of category to allow, mask, redact or block.'},
  {key:'ner.continuation_margin',label:'NER continuation margin',kind:'float',step:'any',min:0,max:1,info:'Threshold reduction for same-category continuations after a confident token. Allowed: number 0–1.'},
  {key:'ner.thresholds',label:'NER thresholds',kind:'json',hint:'JSON object mapping category name to threshold.',info:'Per-category confidence thresholds. JSON object of category to number 0–1.'},
  {key:'ner.recheck.enabled',label:'NER recheck enabled',kind:'boolean',options:[['true','Enabled'],['false','Disabled']],info:'Enable the bounded recheck pass for low-confidence NER fragments with surrounding context. Enabled: run recheck; Disabled: skip it.'},
  {key:'ner.recheck.max_fragments',label:'NER recheck max fragments',kind:'number',min:0,max:64,info:'Maximum low-confidence fragments rechecked per window. Allowed: integer 0–64.'},
  {key:'ner.recheck.context_chars',label:'NER recheck context chars',kind:'number',min:16,max:2048,info:'Surrounding context characters included per recheck fragment. Allowed: integer 16–2048.'},
  {key:'ner.recheck.timeout_ms',label:'NER recheck timeout (ms)',kind:'number',min:1,max:5000,info:'Wall-clock budget for recheck work; late fragments are discarded and timeout keeps first-pass decisions. Allowed: integer 1–5000.'},
  {key:'ner.recheck.margin',label:'NER recheck margin',kind:'float',step:'any',min:0,max:0.5,exclusiveMin:true,info:'Confidence band below the active threshold considered uncertain. Must be greater than 0 and at most 0.5.'},
  {key:'ner.exceptions',label:'NER exceptions',kind:'json',hint:'JSON object mapping category name to array of exact words.',info:'Exact case-sensitive tokenizer word exceptions per active category. JSON object.'},
  {key:'ner.verified_samples',label:'NER verified samples',kind:'json',hint:'JSON array of {text, word, category, expected, language} objects.',info:'Reviewed word/category samples evaluated locally at model load. JSON array.'},
  {key:'ner.models',label:'NER models',kind:'json',hint:'JSON object mapping model name to model configuration.',info:'Named local NER models combined into one detector. JSON object.'}
 ]}
];
SETTINGS_GROUPS.sort((a,b)=>a.title==='General'?-1:b.title==='General'?1:a.title.localeCompare(b.title));
const SETTINGS_FIELDS=SETTINGS_GROUPS.flatMap(group=>group.fields);
function renderSettings(data){
 panel.replaceChildren();
 updateRestartIndicator(data&&data.restart_required);
 restartPrimed=true;
 const values=(data&&data.values)||{};
 const banner=node(panel,'div','');
  banner.className='settings-banner';
  const bannerLead=node(banner,'strong','Editable configuration');
  bannerLead.append(' · saves to CAMOAI_CONFIG, secrets and password are hidden.');
  node(banner,'span','The management password cannot be changed from the dashboard. Change it manually outside the UI (management.api_key_env in the configuration file/environment) and restart CamoAI.');
 const form=node(panel,'form','');form.className='settings-form';
 const controls={},initial={},labels={},searchable=[],fieldGroups={};
 const fieldDirty=field=>{
  const raw=controls[field.key].value, base=initial[field.key];
  if(raw===base)return false;
  if(field.kind==='number'||field.kind==='float'){
   if(raw.trim()===''||base.trim()==='')return true;
   const value=Number(raw), baseValue=Number(base);
   return !Number.isFinite(value)||!Number.isFinite(baseValue)||value!==baseValue;
  }
  if(field.kind==='json'){
   try{return JSON.stringify(JSON.parse(raw))!==JSON.stringify(JSON.parse(base))}catch(e){return true}
  }
  return true;
 };
 const searchWrap=node(form,'div','');searchWrap.className='settings-search';
 const search=document.createElement('input');search.type='search';search.className='settings-search-input';
 search.placeholder='Search settings by name or group (e.g. cache, timeout, workers)';
 search.autocomplete='off';search.spellcheck=false;
 search.setAttribute('aria-label','Search settings');searchWrap.append(search);
 const suggestions=node(searchWrap,'div','');suggestions.className='settings-suggestions';suggestions.hidden=true;
 const hideSuggestions=()=>{suggestions.hidden=true;suggestions.replaceChildren()};
 const focusField=key=>{
  const control=controls[key];if(!control)return;
  hideSuggestions();search.value='';
  const groupDetails=fieldGroups[key];
  if(groupDetails&&!groupDetails.open){groupDetails.open=true;if(typeof groupDetails.ontoggle==='function')groupDetails.ontoggle()}
  if(typeof control.focus==='function')control.focus();
  if(typeof control.scrollIntoView==='function')control.scrollIntoView({block:'center',behavior:'smooth'});
 };
 const showSuggestions=query=>{
  const q=query.trim().toLowerCase();
  if(!q){hideSuggestions();return}
  const matches=searchable.filter(item=>[item.field.key,item.field.label,item.group].some(text=>String(text).toLowerCase().includes(q))).slice(0,8);
  suggestions.replaceChildren();
  if(!matches.length){
   const empty=node(suggestions,'div','No matching settings');empty.className='settings-suggestion-empty';suggestions.hidden=false;return;
  }
  for(const item of matches){
   const suggestion=node(suggestions,'button','');suggestion.type='button';suggestion.className='settings-suggestion';
   node(suggestion,'strong',item.field.key);node(suggestion,'span',item.field.label+' · '+item.group);
   if(item.field.info){const info=node(suggestion,'span',item.field.info);info.className='settings-suggestion-info'}
   suggestion.onmousedown=e=>e.preventDefault();
   suggestion.onclick=()=>focusField(item.field.key);
  }
  suggestions.hidden=false;
 };
 search.oninput=()=>showSuggestions(search.value);
 search.onkeydown=e=>{
  if(e.key==='Escape'){hideSuggestions();return}
  if(e.key==='Enter'){
   e.preventDefault();
   const first=suggestions.querySelector&&suggestions.querySelector('button.settings-suggestion');
   if(first&&typeof first.click==='function')first.click();else showSuggestions(search.value);
  }
 };
 search.onblur=()=>hideSuggestions();
 let savedGroups={};
try{const raw=localStorage.getItem(SETTINGS_GROUPS_KEY);const parsed=raw?JSON.parse(raw):null;if(parsed&&typeof parsed==='object')savedGroups=parsed}catch(e){}
 const groups=[];
 let updateSaveButton=()=>{};
 const updateDirty=track=>{
  const dirty=track.fields.some(field=>fieldDirty(field));
  track.saveButton.hidden=!dirty;
  updateSaveButton();
 };
 for(const groupDefinition of SETTINGS_GROUPS){
  const group=node(form,'details','');group.className='settings-group';
  group.open=savedGroups[groupDefinition.title]===undefined?true:Boolean(savedGroups[groupDefinition.title]);
  const summary=node(group,'summary','');summary.className='settings-group-title';
  node(summary,'strong',groupDefinition.title);
  const groupSave=node(summary,'button','');groupSave.type='button';groupSave.className='settings-group-save';groupSave.hidden=true;
  groupSave.title='Save '+groupDefinition.title+' changes';groupSave.setAttribute('aria-label',groupSave.title);
  const disk=document.createElementNS('http://www.w3.org/2000/svg','svg');
  disk.setAttribute('viewBox','0 0 24 24');disk.setAttribute('aria-hidden','true');
  for(const d of ['M19 21H5a2 2 0 0 1-2-2V5a2 2 0 0 1 2-2h11l5 5v11a2 2 0 0 1-2 2z','M7 3v6h8V3M7 21v-7h10v7']){
   const path=document.createElementNS('http://www.w3.org/2000/svg','path');path.setAttribute('d',d);disk.append(path);
  }
  groupSave.append(disk);
  groupSave.onmousedown=e=>e.stopPropagation();
  groupSave.onclick=async e=>{e.preventDefault();e.stopPropagation();await saveFields(track.fields,groupSave,track.title)};
  const count=node(summary,'span',String(groupDefinition.fields.length)+' settings');count.className='settings-group-count';
  const grid=node(group,'div','');grid.className='settings-fields';
  const track={title:groupDefinition.title,details:group,fields:groupDefinition.fields,saveButton:groupSave};
  groups.push(track);
  group.ontoggle=()=>{
   const state={};
   for(const item of groups)state[item.title]=Boolean(item.details.open);
   try{localStorage.setItem(SETTINGS_GROUPS_KEY,JSON.stringify(state))}catch(e){}
  };
  for(const field of groupDefinition.fields){
   const baseLabelClass=field.kind==='json'?'settings-field settings-field-wide':'settings-field';
   const label=node(grid,'label','');label.className=field.scope==='browser'?baseLabelClass+' settings-field-browser':baseLabelClass;
   const labelText=node(label,'span','');labelText.className='settings-field-label';node(labelText,'span',field.label);
   if(field.info){
    const info=document.createElement('span');info.className='settings-info';info.textContent='i';info.tabIndex=0;info.setAttribute('role','note');
    info.setAttribute('data-tooltip',field.info);info.setAttribute('aria-label',field.label+' information: '+field.info);
    info.onmousedown=e=>{e.preventDefault();e.stopPropagation()};info.onclick=e=>{e.preventDefault();e.stopPropagation()};
    labelText.append(info);
   }
   let control;
   if(field.kind==='select'||field.kind==='boolean'){
    control=document.createElement('select');
    for(const [value,text] of field.options){const option=document.createElement('option');option.value=String(value);option.textContent=text;control.append(option)}
    const current=field.scope==='browser'?field.read():values[field.key];control.value=String(current===undefined||current===null?field.options[0][0]:current);
    if(control.value==='')control.value=String(field.options[0][0]);
   }else if(field.kind==='json'){
    control=document.createElement('textarea');
    control.className='settings-json';
    if(field.placeholder)control.placeholder=field.placeholder;
    const current=values[field.key];
    control.value=current===undefined||current===null?'':JSON.stringify(current,null,2);
   }else{
    control=document.createElement('input');
    control.type=(field.kind==='number'||field.kind==='float')?'number':'text';
    if(field.kind==='float')control.step=field.step||'any';
    if(field.min!==undefined)control.min=String(field.min);
    if(field.max!==undefined)control.max=String(field.max);
    if(field.placeholder)control.placeholder=field.placeholder;
    const current=field.scope==='browser'?field.read():values[field.key];control.value=current===undefined||current===null?'':String(current);
   }
   controls[field.key]=control;initial[field.key]=String(control.value);labels[field.key]=label;label.append(control);fieldGroups[field.key]=group;
   control.oninput=()=>updateDirty(track);control.onchange=()=>updateDirty(track);
   if(field.nullable){
    const restore=node(label,'button','Restore default');restore.type='button';restore.className='settings-field-restore';
    restore.title='Restore the built-in default for '+field.label;
    restore.onmousedown=e=>{e.preventDefault();e.stopPropagation()};
    restore.onclick=async e=>{
     e.preventDefault();e.stopPropagation();
     control.value='';control.oninput();
     if(!fieldDirty(field)){result.textContent=field.label+' is already using the built-in default.';return}
     await saveFields([field],restore,groupDefinition.title);
    };
   }
   if(field.hint){
    const hint=node(label,'small',field.hint);
    if(field.scope==='browser')hint.className='settings-local-hint';
   }
   searchable.push({field,group:groupDefinition.title});
  }
 }
 const actions=node(form,'div','');actions.className='settings-actions';
 const save=node(actions,'button','Save changes');save.type='submit';save.disabled=true;
 updateSaveButton=()=>{save.disabled=!groups.some(track=>track.fields.some(field=>fieldDirty(field)))};
 const result=node(actions,'span','');result.className='settings-result';
 const collectUpdates=(fields)=>{
  const updates={},localUpdates={};
  for(const field of fields){
   const control=controls[field.key];
   const target=field.scope==='browser'?localUpdates:updates;
   if(field.kind==='boolean'){
    if(control.value!==initial[field.key])target[field.key]=control.value==='true';
    continue;
   }
   if(!fieldDirty(field))continue;
   if(field.kind==='number'||field.kind==='float'){
    const value=Number(control.value);
    if(control.value.trim()===''||!Number.isFinite(value)){result.textContent=(field.kind==='number'?'Enter a whole number for ':'Enter a number for ')+field.label;return null}
    if(field.kind==='number'&&!Number.isInteger(value)){result.textContent='Enter a whole number for '+field.label;return null}
    if(field.exclusiveMin&&value<=field.min){result.textContent=field.label+' must be greater than '+field.min+'.';return null}
    if(field.exclusiveMax&&value>=field.max){result.textContent=field.label+' must be less than '+field.max+'.';return null}
    if((field.min!==undefined&&value<field.min)||(field.max!==undefined&&value>field.max)){
     const low=field.min===undefined?'-∞':field.min+(field.exclusiveMin?' (exclusive)':'');
     const high=field.max===undefined?'∞':field.max+(field.exclusiveMax?' (exclusive)':'');
     result.textContent=field.label+' must be between '+low+' and '+high+'.';return null
    }
    target[field.key]=value;
    continue;
   }
   if(field.kind==='json'){
    if(field.nullable&&control.value.trim()===''){target[field.key]=null;continue}
    let parsed;
    try{parsed=JSON.parse(control.value)}catch(e){result.textContent='Invalid JSON for '+field.label+': '+e.message;return null}
    if(parsed===null&&!field.nullable){result.textContent='Invalid JSON for '+field.label+': value cannot be null.';return null}
    target[field.key]=parsed;
    continue;
   }
   if(control.value===''&&initial[field.key]!==''){target[field.key]=null;continue}
   target[field.key]=control.value;
   continue;
  }
  return {updates,localUpdates};
 };
 const saveFields=async(fields,trigger,scope)=>{
  const collected=collectUpdates(fields);
  if(!collected)return;
  const {updates,localUpdates}=collected;
  const serverKeys=Object.keys(updates),localKeys=Object.keys(localUpdates);
  if(!serverKeys.length&&!localKeys.length){result.textContent='No changes to save.';return}
  const snapshots={};
  for(const field of fields){
   if(Object.prototype.hasOwnProperty.call(updates,field.key)||Object.prototype.hasOwnProperty.call(localUpdates,field.key))
    snapshots[field.key]=controls[field.key].value;
  }
  const savedText=(field,value)=>{
   if(value===null||value===undefined)return field.kind==='json'?'':'';
   if(field.kind==='number'||field.kind==='float')return String(Number(value));
   if(field.kind==='json')return JSON.stringify(value,null,2);
   return String(value);
  };
  trigger.disabled=true;result.textContent='Saving…';
  try{
   let response=null;
   if(serverKeys.length){
    response=await api('/settings','POST',updates);
    for(const field of fields){
     if(field.scope==='browser'||!Object.prototype.hasOwnProperty.call(updates,field.key))continue;
     const control=controls[field.key],sent=savedText(field,updates[field.key]);
     initial[field.key]=sent;
     if(control.value===snapshots[field.key])control.value=sent;
    }
   }
   for(const field of fields){
    if(field.scope!=='browser'||!Object.prototype.hasOwnProperty.call(localUpdates,field.key))continue;
    field.write(localUpdates[field.key]);
    const control=controls[field.key],sent=savedText(field,localUpdates[field.key]);
    initial[field.key]=sent;
    if(control.value===snapshots[field.key])control.value=sent;
   }
   for(const track of groups)updateDirty(track);
   if(serverKeys.length){
    updateRestartIndicator(response&&response.restart_required);
    const restart=Array.isArray(response&&response.restart_required)?response.restart_required:[];
    const prefix=scope?'Saved '+scope+' group. ':'Saved. ';
    result.textContent=restart.length?prefix+'Restart CamoAI to apply: '+restart.join(', ')+'.'
     :(scope?'Saved '+scope+' group and reloaded.':'Saved and reloaded.');
   }else{
    result.textContent=scope?'Saved '+scope+' in this browser.':'Saved in this browser.';
   }
  }catch(err){result.textContent=err.message}
  finally{trigger.disabled=false;updateSaveButton()}
 };
 form.onsubmit=async e=>{e.preventDefault();await saveFields(SETTINGS_FIELDS,save)};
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
function openTraceEvent(row){
 if(!row)return;
 if(refreshTimer){clearTimeout(refreshTimer);refreshTimer=0}
 traceEventFallback=row;traceSelectedKey=rowKey(row);diagnoseMode='trace';
 tab=DIAGNOSE_INDEX;page=0;lastData=null;view='console';
 applyViewControls();
 tabs.forEach((button,index)=>button.classList.toggle('active',index===tab));
 renderDiagnose();
 if($('#status'))$('#status').textContent='Diagnose · Request trace';
 if(key&&typeof fetch==='function'&&(traceEventsLoading||!traceEventsLoaded)){
  const epoch=authEpoch, sessionKey=key;
  loadTraceEvents().then(()=>{if(epoch===authEpoch&&key===sessionKey&&tab===DIAGNOSE_INDEX&&diagnoseMode==='trace'&&view==='console')renderDiagnose()}).catch(()=>{});
 }
}
function show(data,g){
 lastData=data;panel.replaceChildren();
 const current=TABS[tab], renderer=current.renderer;
 if(renderer==='raw'){node(panel,'pre',data??'');return}
 if(renderer==='recommendations'){renderRecommendations(data);return}
 if(renderer==='diagnose'){renderDiagnose();return}
 data=data||{};
 const rows=data.events||data.findings||[];
 const facets=data.facets||{};
 renderFilterBar(panel,facets);
 const table=node(panel,'table','');table.className='data-table';
 const thead=node(table,'thead','');const hr=node(thead,'tr','');
 const columns=data.findings?[['Time',null],['Category','category'],['Provider','provider'],['Model','model'],['Effort','effort'],['Details',null],['',null]]
  :renderer==='logs'?[['Time',null],['Message','message'],['Provider','provider'],['Model','model'],['Effort','effort'],['Details',null],['Trace',null]]
  :[['Time',null],['Decision','decision'],['Provider','provider'],['Model','model'],['Effort','effort'],['Details',null],['Trace',null]];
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
  else{const traceButton=node(node(tr,'td',''),'button','Trace');traceButton.onclick=()=>openTraceEvent(row)}
 }
 const pages=Math.max(1,Number(data.pages)>0?Number(data.pages):Math.ceil((Number(data.total)||rows.length||1)/pageSize));
 pagerButtons(panel,{pages,onGo:p=>{page=p;refresh()}});
}
function applyViewControls(){
 const titles={dashboard:'Dashboard',console:'Local console',settings:'Settings'};
 for(const [selector,name] of [['#view-dashboard','dashboard'],['#view-console','console'],['#view-settings','settings']]){
  const button=$(selector);if(button)button.classList.toggle('active',view===name);
 }
 const dashboard=view==='dashboard', consoleView=view==='console', settings=view==='settings';
 for(const [selector,visible] of [['#refresh',!settings],['#cards',dashboard],['#console-nav',consoleView],['section',consoleView||settings]]){
  const el=$(selector);if(el)el.hidden=!visible;
 }
 for(const el of document.querySelectorAll('.dashboard-only'))el.hidden=!dashboard;
 for(const el of document.querySelectorAll('.console-only'))el.hidden=!consoleView;
 if($('#view-title'))$('#view-title').textContent=' / '+(titles[view]||'Dashboard');
}
function setView(next){
 if(!VIEWS.includes(next)||view===next)return;
 view=next;
 try{localStorage.setItem(VIEW_KEY,view)}catch(e){}
 if(next!=='dashboard'){lastData=null;panel.textContent='Loading…'}
 if(next==='console')resetPaging();
 refresh();
}
async function refresh(){const g=++generation;
 if(refreshTimer){clearTimeout(refreshTimer);refreshTimer=0}
 try{const stats=await api('/stats');if(g!==generation)return;
 autoLogin=false;
 const defaultPassword=key===DEFAULT_KEY;
 if($('#default-password-warning'))$('#default-password-warning').hidden=!defaultPassword;
 $('main').hidden=false;$('form').hidden=true;$('#logout').hidden=false;if(!idleTimer)startIdle();
 if(!restartPrimed&&view!=='settings'){restartPrimed=true;api('/settings').then(data=>{if(key)updateRestartIndicator(data&&data.restart_required)}).catch(()=>{})}
 applyViewControls();
 tabs.forEach((b,i)=>b.classList.toggle('active',i===tab));
 if(view==='settings'){
  const data=await api('/settings');if(g!==generation)return;
  renderSettings(data);$('#status').textContent=statusLabel(stats)+' · Settings';
  return;
 }
 if(view==='dashboard'){
  renderCards(stats);$('#status').textContent=statusLabel(stats,refreshLabel());
  return;
 }
 const current=TABS[tab];
 if(current.renderer==='diagnose'){
  if(diagnoseMode==='trace'){await loadTraceEvents();if(g!==generation)return}
  if(tab===DIAGNOSE_INDEX&&view==='console')renderDiagnose();
  $('#status').textContent='Diagnose · dry-run and trace metadata only';return;
 }
 if(current.renderer==='inspector'){if(!panel.querySelector('textarea'))renderInspector();$('#status').textContent='Inspector · dry run, nothing is sent upstream';return}
 if(current.renderer==='categories'){renderCategories(stats);$('#status').textContent=statusLabel(stats);return}
 const query=current.list?listQuery():'';
 const data=await api(current.path+query);if(g!==generation)return;
 const pages=Math.max(1,Number(data.pages)||1);
 if(current.list&&page>=pages){page=pages-1;return refresh()}
 show(data,g);$('#status').textContent=statusLabel(stats,current.refresh?refreshLabel():'');
 }catch(e){if(g!==generation)return;
  if(autoLogin&&e.message==='Invalid management key'){autoLogin=false;key='';store.remove();$('#status').textContent='Enter your management key to inspect local activity.';return}
  if($('main').hidden||e.message==='Invalid management key')return disconnect(e.message);panel.textContent=e.message}
 if(TABS[tab].refresh&&refreshMs)refreshTimer=setTimeout(()=>{refreshTimer=0;if(g===generation)refresh()},refreshMs);
}
tabs.forEach((b,i)=>{const current=TABS[i];if(!current)return;b.textContent=current.name;b.onclick=()=>{tab=i;resetPaging();lastData=null;panel.textContent='Loading…';refresh()}});
$('form').onsubmit=e=>{e.preventDefault();key=$('input').value;$('input').value='';store.set(key);resetDiagnoseState();refresh()};
$('#logout').onclick=()=>disconnect('Logged out');
$('#interval').onchange=e=>applyRefreshMs(Number(e.target.value)||0);
$('#window').onchange=e=>{windowMs=Number(e.target.value)||300000;try{localStorage.setItem('camoai_chart_window',String(windowMs))}catch(err){}if(lastStats&&view==='dashboard')renderCards(lastStats)};
if($('#interval'))$('#interval').value=String(refreshMs);
if($('#window'))$('#window').value=String(windowMs);
if($('#page-size')){$('#page-size').value=String(pageSize);$('#page-size').onchange=e=>{const value=Number(e.target.value);if(PAGE_OPTIONS.includes(value))applyPageSize(value)}}
if($('#mode-filter'))$('#mode-filter').onchange=e=>{eventMode=e.target.value;resetPaging();if(key)refresh()};
if($('#would-filter'))$('#would-filter').onchange=e=>{wouldDecision=e.target.value;resetPaging();if(key)refresh()};
if($('#now'))$('#now').onclick=()=>{if(!key)return;refresh()};
$('#view-dashboard').onclick=()=>setView('dashboard');
if($('#view-console'))$('#view-console').onclick=()=>setView('console');
if($('#view-settings'))$('#view-settings').onclick=()=>setView('settings');
if($('#theme-toggle'))$('#theme-toggle').onclick=()=>{const next=currentTheme()==='dark'?'light':'dark';applyTheme(next,true)};
if($('#restart-required'))$('#restart-required').onclick=()=>{if(pendingRestart.length)$('#status').textContent='Restart required to apply: '+pendingRestart.join(', ')+'. Restart CamoAI outside the dashboard.'};
if(key&&typeof fetch==='function')refresh();
