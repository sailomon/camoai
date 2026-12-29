// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(`${__dirname}/../src/ops/dashboard/dashboard.js`, 'utf8');
const html = fs.readFileSync(`${__dirname}/../src/ops/dashboard/index.html`, 'utf8');

function element(tag) {
  return {
    tag, children: [], className: '', hidden: false, value: '', disabled: false, textContent: '',
    style: {setProperty(name, value) {this[name] = value}},
    append(...children) {this.children.push(...children)},
    replaceChildren() {this.children = []},
    setAttribute(name, value) {(this.attributes ||= {})[name] = value},
    removeAttribute(name) {if (this.attributes) delete this.attributes[name]},
    querySelector() {return null}
  };
}
function renderedText(node) {
  if (!node) return '';
  const parts = [];
  if (node.textContent !== undefined && node.textContent !== null && node.textContent !== '') parts.push(String(node.textContent));
  for (const child of node.children || []) parts.push(renderedText(child));
  return parts.filter(Boolean).join(' ');
}
const panel = element('section');
const cards = element('div');
const navButtons = Array.from({length: 8}, () => element('button'));
const document = {
  createElement: element,
  createElementNS: (_, tag) => element(tag),
  querySelector: name => name === 'section' ? panel : name === '#cards' ? cards : element(name),
  querySelectorAll: selector => selector === 'nav button' ? navButtons : []
};
const {TABS, listQueryFor, render, renderCards, renderCategories, renderRecommendations} = vm.runInNewContext(
  source + '\n({TABS,listQueryFor:(mode,would,index)=>{eventMode=mode;wouldDecision=would;tab=index;return listQuery()},render:(index,data)=>{tab=index;page=0;for(const k in filterState)delete filterState[k];show(data,0)},renderCards,renderCategories,renderRecommendations})',
  {document, window: {}}
);

const expected = [
  {name: 'Audit', path: '/audit', renderer: 'events', list: true, modeFilter: true, wouldFilter: true},
  {name: 'Detections', path: null, renderer: 'categories'},
  {name: 'Live logs', path: '/logs', renderer: 'logs', list: true, modeFilter: true, refresh: true},
  {name: 'Metrics', path: '/metrics', renderer: 'raw'},
  {name: 'Discovery', path: '/discovery/findings', renderer: 'findings', list: true},
  {name: 'Recommendations', path: '/discovery/recommendations', renderer: 'recommendations'},
  {name: 'Inspector', path: null, renderer: 'inspector'},
  {name: 'Config', path: '/config', renderer: 'config'}
];
assert.equal(TABS.length, expected.length);
assert.equal(new Set(TABS.map(tab => tab.renderer)).size, expected.length);
for (let i = 0; i < expected.length; i++) {
  for (const [field, value] of Object.entries(expected[i])) {
    assert.equal(TABS[i][field], value, `tab ${i} ${field}`);
  }
  if (expected[i].path) assert.ok(TABS[i].path.startsWith('/'), `tab ${i} path`);
}
assert.deepEqual(navButtons.map(button => button.textContent), Array.from(TABS, tab => tab.name));
const nav = html.match(/<nav>(.*?)<\/nav>/s)[1];
const navLabels = [...nav.matchAll(/<button>([^<]+)<\/button>/g)].map(match => match[1]);
assert.deepEqual(navLabels, Array.from(TABS, tab => tab.name));

for (let i = 0; i < TABS.length; i++) {
  const query = listQueryFor('shadow', 'blocked', i);
  assert.match(query, /^\?limit=\d+&page=\d+/);
  assert.equal(query.includes('mode=shadow'), Boolean(TABS[i].modeFilter), `tab ${i} mode query`);
  assert.equal(query.includes('would_decision=blocked'), Boolean(TABS[i].wouldFilter), `tab ${i} would query`);
}

render(3, 'raw metrics');
assert.equal(panel.children.length, 1);
assert.equal(panel.children[0].tag, 'pre');
assert.equal(panel.children[0].textContent, 'raw metrics');

render(5, {recommendations: [], scanned_requests: 0});
assert.ok(panel.children.some(child => child.textContent === 'Scanned requests: 0'));

render(7, {enabled: true});
assert.equal(panel.children[0].textContent, 'Effective configuration · read-only, secrets hidden');
assert.equal(panel.children[1].tag, 'pre');

for (const [index, label] of [[0, 'Decision'], [2, 'Message'], [4, 'Category']]) {
  render(index, index === 0 ? {events: [], pages: 1, total: 0}
    : index === 2 ? {events: [], pages: 1, total: 0}
    : {findings: [], pages: 1, total: 0});
  const table = panel.children.find(child => child.tag === 'table');
  const headers = table.children.find(child => child.tag === 'thead').children[0].children;
  assert.equal(headers[1].children[0].textContent, label, `tab ${index} header`);
}

for (const payload of [{}, {events: null, findings: null}]) {
  render(0, payload);
  assert.match(renderedText(panel), /No entries on this page\./);
  assert.doesNotMatch(renderedText(panel), /\b(?:NaN|undefined|Invalid Date)\b/);
}
render(0, {events: [{timestamp: null, decision: null, provider: null, model: null, effort: null}]});
const blankEvent = panel.children.find(child => child.tag === 'table')
  .children.find(child => child.tag === 'tbody').children;
assert.equal(blankEvent.length, 1);
assert.equal(blankEvent[0].children[0].textContent, '');
assert.equal(blankEvent[0].children[1].textContent, '');
assert.doesNotMatch(renderedText(panel), /\b(?:NaN|undefined|Invalid Date)\b/);

render(4, {findings: [{id: 7}], pages: 1, total: 1});
const blankFinding = panel.children.find(child => child.tag === 'table')
  .children.find(child => child.tag === 'tbody').children;
assert.equal(blankFinding.length, 1);
assert.equal(blankFinding[0].children[0].textContent, '');
assert.doesNotMatch(renderedText(panel), /\b(?:NaN|undefined|Invalid Date)\b/);

for (const payload of [{}, null]) {
  render(5, payload);
  assert.match(renderedText(panel), /Scanned requests: n\/a/);
  assert.match(renderedText(panel), /No recommendations on this page\./);
  assert.doesNotMatch(renderedText(panel), /\b(?:NaN|undefined|Invalid Date)\b/);
}
render(5, {scanned_requests: 0, recommendations: [{category: null, additional_matches_estimate: null, suggestion: null}]});
assert.match(renderedText(panel), /Scanned requests: 0/);
assert.doesNotMatch(renderedText(panel), /\b(?:NaN|undefined|null|Invalid Date)\b/);

for (const stats of [null, {}, {detections: {email: null, phone: 0}}]) {
  panel.replaceChildren();
  renderCategories(stats);
  assert.match(renderedText(panel), /Secrets masked by category/);
  assert.match(renderedText(panel), /No detections recorded yet\./);
  assert.doesNotMatch(renderedText(panel), /\b(?:NaN|undefined|Invalid Date)\b/);
}

renderCards(null);
assert.equal(cards.children.length, 0);
renderCards({});
assert.equal(cards.children.length, 0);
renderCards({completed: 0, blocked: null, masked_secrets: null, latency_ms: null, status_codes: null, shadow: null});
assert.ok(cards.children.length >= 2);
assert.doesNotMatch(renderedText(cards), /\b(?:NaN|undefined|null)\b/);

render(3, null);
assert.equal(renderedText(panel), '');