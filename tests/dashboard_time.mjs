// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

process.env.TZ = 'UTC';
const FROZEN_NOW = 1700000000123;
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import {fileURLToPath} from 'node:url';
const dirname = path.dirname(fileURLToPath(import.meta.url));
const source = fs.readFileSync(`${dirname}/../src/ops/dashboard/dashboard.js`, 'utf8');
function element(tag) {
  return {
    tag, children: [], className: '', hidden: false, value: '', disabled: false,
    append(...children) {this.children.push(...children)},
    replaceChildren() {this.children = []},
    setAttribute(name, value) {(this.attributes ||= {})[name] = value},
    querySelector() {return null}
  };
}
const panel = element('section');
const document = {
  createElement: element,
  createElementNS: (_, tag) => element(tag),
  querySelector: name => name === 'section' ? panel : element(name),
  querySelectorAll: () => []
};
class FrozenDate extends Date {
  constructor(...args) {super(...(args.length ? args : [FROZEN_NOW]))}
  static now() {return FROZEN_NOW}
}
const {eventDate,normalizePageInput,render,renderCategories,categorySort,fmt,formatUptime,statusLabel} = vm.runInNewContext(
  source + '\n({eventDate,normalizePageInput,categorySort,renderCategories,fmt,formatUptime,statusLabel,render:(index,data)=>{tab=index;page=0;for(const k in filterState)delete filterState[k];show(data,0)}})',
  {document, window: {}, Date: FrozenDate}
);
function tableParts() {
  const table = panel.children.find(child => child.tag === 'table');
  return {table, head: table.children.find(child => child.tag === 'thead'), body: table.children.find(child => child.tag === 'tbody')};
}
for (const [tab,data,label,model,effort] of [
  [4,{findings:[{first_seen:1700000000,provider:'internal',category:'email',model:'gpt-4o',effort:'high'}],pages:1,total:1},'email','gpt-4o','high'],
  [0,{events:[{timestamp:1700000000000,provider:'internal',decision:'masked',model:'claude-3',effort:'max'}],pages:1,total:1},'masked','claude-3','max']
]) {
  render(tab,data);
  const {head,body} = tableParts();
  assert.ok(head.children[0].children.length >= 6);
  if (tab === 4) assert.equal(head.children[0].children.length,7);
  const cells = body.children[0].children;
  assert.equal(cells[0].textContent,new Date(1700000000000).toLocaleTimeString());
  assert.equal(cells[1].textContent,label);
  assert.equal(cells[2].textContent,'internal');
  assert.equal(cells[3].textContent,model);
  assert.equal(cells[4].textContent,effort);
  assert.equal(head.children[0].children[3].children[0].textContent,'Model');
  assert.equal(head.children[0].children[4].children[0].textContent,'Effort');
  if (tab === 4) {
    assert.equal(cells[6].children[0].textContent,'Dismiss false positive');
    assert.equal(head.children[0].children[1].children.length,2);
    const filterList = head.children[0].children[1].children[1].children[1];
    assert.equal(filterList.children.length,1);
    assert.equal(filterList.children[0].textContent,'No values');
  }
}
render(0,{events:[{timestamp:1700000000000,provider:'internal',decision:'allowed'}],pages:1,total:1});
const bareCells = tableParts().body.children[0].children;
assert.equal(bareCells[3].textContent,'');
assert.equal(bareCells[4].textContent,'');
render(0,{events:[{timestamp:1700000000000,provider:'internal',decision:'masked',model:'gpt-4o',effort:'high'}],facets:{model:['claude-3','gpt-4o'],effort:['high','low']},pages:1,total:1});
const eventHeaders = tableParts().head.children[0].children;
assert.equal(eventHeaders[3].children[0].textContent,'Model');
assert.equal(eventHeaders[4].children[0].textContent,'Effort');
const modelMenu = eventHeaders[3].children[1].children[1];
assert.deepEqual(modelMenu.children.map(row => row.children.find(child => child.tag === 'span').textContent),['claude-3','gpt-4o']);
const effortMenu = eventHeaders[4].children[1].children[1];
assert.deepEqual(effortMenu.children.map(row => row.children.find(child => child.tag === 'span').textContent),['high','low']);
const categoryRow = () => tableParts().body.children[0].children;
render(4,{findings:[{first_seen:1700000000,provider:'internal',category:'email'}],facets:{category:['email','phone']},pages:1,total:1});
const categoryHeader = tableParts().head.children[0].children[1];
const menuList = categoryHeader.children[1].children[1];
assert.equal(menuList.children.length,2);
assert.equal(menuList.children[0].children.find(child => child.tag === 'span').textContent,'email');
assert.equal(menuList.children[1].children.find(child => child.tag === 'span').textContent,'phone');
const pager = () => panel.children.find(child => child.className === 'pager');
render(4,{findings:[],cursor:0,has_more:false});
assert.ok(pager());
assert.equal(pager().children.filter(child => child.tag === 'button').length,3);
assert.ok(pager().children.filter(child => child.tag === 'button').every(button => button.disabled));
assert.equal(pager().children[3].disabled,true);
render(4,{findings:Array.from({length:25},(_,id)=>({id,first_seen:1700000000,provider:'internal',category:'email'})),pages:4,total:100});
const pagerButtons = pager().children.filter(child => child.tag === 'button');
assert.equal(pagerButtons.length,3);
assert.equal(pagerButtons[0].disabled,true);
assert.equal(pagerButtons[1].disabled,true);
assert.equal(pagerButtons[2].disabled,false);
const info = pager().children.find(child => child.className === 'page-info');
const input = info.children.find(child => child.tag === 'input');
assert.equal(input.value,'1');
assert.equal(input.max,'4');
assert.equal(normalizePageInput(' 3 ',4),2);
assert.equal(normalizePageInput('4',4),3);
assert.equal(normalizePageInput('0',4),null);
assert.equal(normalizePageInput('5',4),null);
assert.equal(normalizePageInput('2.5',4),null);
assert.equal(normalizePageInput('abc',4),null);
assert.equal(eventDate({first_seen: 1700000000}).getTime(), 1700000000000);
assert.equal(eventDate({timestamp: 1700000000123}).getTime(), 1700000000123);
assert.equal(eventDate({timestamp: 0}).getTime(), 0);

const stats = {detections: {email: 2, phone: 5, iban: 1}};
renderCategories(stats);
const detTable = () => panel.children[1].children[0];
const detRows = () => detTable().children[1].children.map(row => row.children.map(cell => cell.textContent));
assert.deepEqual(detRows(), [['phone', '5', '62.5%'], ['email', '2', '25%'], ['iban', '1', '12.5%']]);
const detHeaders = () => detTable().children[0].children[0].children;
assert.equal(detHeaders()[0].children[0].textContent, 'Name');
assert.equal(detHeaders()[1].children[0].textContent, 'Value ▼');
assert.equal(detHeaders()[2].children[0].textContent, 'Share');
detHeaders()[1].children[0].onclick();
assert.deepEqual(detRows(), [['iban', '1', '12.5%'], ['email', '2', '25%'], ['phone', '5', '62.5%']]);
assert.equal(detHeaders()[1].children[0].textContent, 'Value ▲');
detHeaders()[0].children[0].onclick();
assert.deepEqual(detRows(), [['email', '2', '25%'], ['iban', '1', '12.5%'], ['phone', '5', '62.5%']]);
assert.equal(detHeaders()[0].children[0].textContent, 'Name ▲');
assert.equal(categorySort.key, 'name');
assert.equal(categorySort.dir, 'asc');
assert.equal(fmt(999), '999');
assert.equal(fmt(1000), '1k');
assert.equal(fmt(1500), '1,5k');
assert.equal(fmt(1564), '1,564k');
assert.equal(fmt(999999), '999,999k');
assert.equal(fmt(999999.9), '1M');
assert.equal(fmt(12345678), '12,346M');
assert.equal(fmt(54103986), '54,104M');
assert.equal(fmt(11513683), '11,514M');
// Semantic contract: every rendered value stays within unit rounding tolerance.
function parseCount(text) {
  const match = /^(-?\d+(?:,\d+)?)([kMBTPE])?$/.exec(text);
  assert.ok(match, `unexpected fmt output: ${text}`);
  const scale = match[2] ? 1000 ** ('kMBTPE'.indexOf(match[2]) + 1) : 1;
  return {value: Number(match[1].replace(',', '.')) * scale, unit: match[2] || ''};
}
for (const [input, expectedUnit, tolerance] of [
  [1564, 'k', 0.0005 * 1e3],
  [999999, 'k', 0.0005 * 1e3],
  [999999.9, 'M', 0.0005 * 1e6],
  [1000000, 'M', 0.0005 * 1e6],
  [1500000, 'M', 0.0005 * 1e6],
  [12345678, 'M', 0.0005 * 1e6],
  [54103986, 'M', 0.0005 * 1e6],
  [11513683, 'M', 0.0005 * 1e6],
  [-1564, 'k', 0.0005 * 1e3],
  [1e12, 'T', 0.0005 * 1e12],
  [1e18, 'E', 0.0005 * 1e18]
]) {
  const parsed = parseCount(fmt(input));
  assert.equal(parsed.unit, expectedUnit);
  assert.ok(Math.abs(parsed.value - input) <= tolerance,
    `${input} rendered as ${fmt(input)} outside ${expectedUnit} rounding tolerance`);
}
assert.equal(fmt(0), '0');
assert.equal(fmt(100.4), '100');
assert.equal(fmt(12.345), '12,35');
assert.equal(fmt(Infinity), '0');
assert.equal(fmt(NaN), '0');
assert.equal(formatUptime(0), '0s');
assert.equal(statusLabel({uptime_seconds: 0}), `Updated ${new Date(FROZEN_NOW).toLocaleTimeString()} · Up 0s`);
assert.equal(formatUptime(90061), '1d 1h 1m 1s');
for (const invalid of [undefined, null, '', 'abc', NaN, Infinity, -1, -0.5]) {
  assert.equal(formatUptime(invalid), 'brak danych');
}
for (const missing of [{}, {uptime_seconds: null}, {uptime_seconds: -1}]) {
  assert.ok(statusLabel(missing).includes('brak danych'));
  assert.ok(!statusLabel(missing).includes('Up '));
}
