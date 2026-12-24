// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

#pragma once
namespace camo {
inline constexpr char dashboard_html[] = R"HTML(<!doctype html>
<html lang="en"><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<meta http-equiv="Content-Security-Policy" content="default-src 'none'; script-src 'unsafe-inline'; style-src 'unsafe-inline'; connect-src 'self'; base-uri 'none'; form-action 'none'">
<title>CamoAI · Local console</title>
<style>
body{font:15px system-ui;color:#172e32;background:#f3f6f5;margin:4vw auto;padding:0 4vw;max-width:1180px}header,form,nav{display:flex;align-items:center;gap:12px;flex-wrap:wrap}header{justify-content:space-between}small{color:#496d67}button,input,section,article{border:1px solid #d5e0dc;border-radius:10px;padding:12px;background:white}button{cursor:pointer;color:#12534a;font-weight:600}button:hover,button.active,form button{background:#11594f;color:white}main{margin:24px 0}#cards{display:grid;grid-template-columns:repeat(auto-fit,minmax(120px,1fr));gap:10px;margin-bottom:20px}strong{display:block;font-size:26px}section{margin-top:14px;overflow:auto}article{margin:10px 0}pre{white-space:pre-wrap;overflow-wrap:anywhere;line-height:1.55}td,th{text-align:left;padding:10px;border-bottom:1px solid #eee;vertical-align:top}table{border-collapse:collapse;width:100%}summary{cursor:pointer}</style>
<header><h1>CamoAI <small> / Local console</small></h1><form><input type=password placeholder="Management key" aria-label="Management key" autocomplete=off required><button>Connect</button></form><button id=logout hidden>Disconnect</button></header>
<p id=status role=status>Enter your management key to inspect local activity.</p>
<main hidden><div id=cards></div><nav><button>Audit</button><button>Live logs</button><button>Metrics</button><button>Discovery</button><button>Recommendations</button></nav><section></section></main>
<script>
'use strict';
const $=s=>document.querySelector(s), tabs=[...document.querySelectorAll('nav button')], panel=$('section');
const paths=['/audit','/logs','/metrics','/discovery/findings','/discovery/recommendations'];
let key='', tab=0, generation=0, after=0;
const findingsPageSize=100;
function node(parent,tag,text){const n=document.createElement(tag); n.textContent=text; parent.append(n); return n}
function disconnect(message){generation++; key=''; after=0; $('main').hidden=true; $('form').hidden=false; $('#logout').hidden=true; panel.replaceChildren(); $('#cards').replaceChildren(); $('#status').textContent=message}
async function api(path,method='GET'){
 const r=await fetch(path,{method,headers:{Authorization:'Bearer '+key},cache:'no-store',redirect:'error',credentials:'omit'});
 if(!r.ok)throw Error(r.status===401?'Invalid management key':`HTTP ${r.status} · Check whether this feature is enabled`);
 return path==='/metrics'?r.text():r.json();
}
function eventDate(row){return new Date(row.timestamp??(row.first_seen*1000))}
function show(data,g){
 panel.replaceChildren();
 if(tab===2 || tab===4){node(panel,'pre',tab===2?data:JSON.stringify(data,null,2));return}
 const rows=data.events||data.findings;
 if(!rows.length)node(panel,'p','No entries on this page.');
 if(data.events)rows.reverse();
 const table=node(panel,'table','');
 for(const row of rows){const tr=node(table,'tr','');
 node(tr,'td',eventDate(row).toLocaleTimeString());
 node(tr,'td',row.decision||row.message||row.category);node(tr,'td',row.provider||'');
 const detail=node(node(tr,'td',''),'details','');node(detail,'summary','Metadata');node(detail,'pre',JSON.stringify(row,null,2));
 if(data.findings)node(node(tr,'td',''),'button','Dismiss false positive').onclick=async()=>{
 try{await api('/discovery/findings/'+encodeURIComponent(row.id)+'/dismiss','POST');if(g===generation)refresh()}
 catch(e){if(g===generation)$('#status').textContent=e.message}};
 }
 if(data.findings){if(after)node(panel,'button','First page').onclick=()=>{after=0;refresh()};if(rows.length===findingsPageSize)node(panel,'button','Next page').onclick=()=>{after=data.cursor;refresh()}}
}
async function refresh(){const g=++generation;
 try{const stats=await api('/stats');if(g!==generation)return;
 $('main').hidden=false;$('form').hidden=true;$('#logout').hidden=false;$('#cards').replaceChildren();
 for(const k of ['active','completed','blocked','failed','streams','log_dropped'])if(k in stats)node(node($('#cards'),'article',k),'strong',stats[k]);
 tabs.forEach((b,i)=>b.classList.toggle('active',i===tab));
 const data=await api(paths[tab]+(after?'?after='+after:''));if(g!==generation)return;
 show(data,g);$('#status').textContent='Updated '+new Date().toLocaleTimeString()+(tab===1?' · Refreshing every 2 seconds':'');
 }catch(e){if(g!==generation)return;if($('main').hidden||e.message==='Invalid management key')return disconnect(e.message);panel.textContent=e.message}
 if(tab===1)setTimeout(()=>{if(g===generation)refresh()},2000);
}
tabs.forEach((b,i)=>b.onclick=()=>{tab=i;after=0;panel.textContent='Loading…';refresh()});
$('form').onsubmit=e=>{e.preventDefault();key=$('input').value;$('input').value='';refresh()};
$('#logout').onclick=()=>disconnect('Disconnected');window.onpagehide=()=>disconnect('Disconnected');
</script></html>)HTML";
}
