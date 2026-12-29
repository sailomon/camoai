// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import vm from 'node:vm';
import {fileURLToPath} from 'node:url';
const dirname = path.dirname(fileURLToPath(import.meta.url));
const source = fs.readFileSync(`${dirname}/../src/ops/dashboard/dashboard.js`, 'utf8');
const html = fs.readFileSync(`${dirname}/../src/ops/dashboard/index.html`, 'utf8');
const css = fs.readFileSync(`${dirname}/../src/ops/dashboard/dashboard.css`, 'utf8');

function element(tag) {
  const el = {
    tag, children: [], className: '', hidden: false, value: '', disabled: false, textContent: '',
    style: {setProperty(name, value) {this[name] = value}},
    append(...children) {this.children.push(...children)},
    replaceChildren(...children) {this.children = children; this.textContent = ''},
    setAttribute(name, value) {(this.attributes ||= {})[name] = value},
    removeAttribute(name) {if (this.attributes) delete this.attributes[name]},
    querySelector() {return null}
  };
  el.classList = {
    add(name) {const names = el.className.split(/\s+/).filter(Boolean); if (!names.includes(name)) names.push(name); el.className = names.join(' ');},
    remove(name) {el.className = el.className.split(/\s+/).filter(n => n && n !== name).join(' ');},
    contains(name) {return el.className.split(/\s+/).includes(name);},
    toggle(name, force) {const on = force === undefined ? !this.contains(name) : Boolean(force); if (on) this.add(name); else this.remove(name); return on;}
  };
  return el;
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
const refresh = element('div');
const consoleNav = element('nav');
const viewDashboard = element('button');
const viewConsole = element('button');
const viewSettings = element('button');
const viewTitle = element('small');
const restartButton = element('button');
const dashboardOnly = element('label');
const consoleOnly = element('label');
const elements = {'section': panel, '#cards': cards, '#refresh': refresh, '#console-nav': consoleNav,
  '#view-dashboard': viewDashboard, '#view-console': viewConsole, '#view-settings': viewSettings, '#view-title': viewTitle,
  '#restart-required': restartButton};
const navButtons = Array.from({length: 7}, () => element('button'));
const document = {
  createElement: element,
  createElementNS: (_, tag) => element(tag),
  querySelector: name => elements[name] || element(name),
  querySelectorAll: selector => selector === 'nav button' ? navButtons
    : selector === '.dashboard-only' ? [dashboardOnly]
    : selector === '.console-only' ? [consoleOnly] : []
};
const stored = new Map([['camoai_view', 'settings']]);
const localStorage = {getItem: k => stored.has(k) ? stored.get(k) : null, setItem: (k, v) => stored.set(k, String(v))};
const context = {document, window: {}, localStorage, setInterval: () => 1, clearInterval: () => {}, setTimeout: () => 1, clearTimeout: () => {}};
const {TABS, listQueryFor, render, renderCards, renderCategories, renderRecommendations, renderSettings, applyViewControls, setView} = vm.runInNewContext(
  source + '\n({TABS,listQueryFor:(mode,would,index)=>{eventMode=mode;wouldDecision=would;tab=index;return listQuery()},render:(index,data)=>{tab=index;page=0;for(const k in filterState)delete filterState[k];show(data,0)},renderCards,renderCategories,renderRecommendations,renderSettings,applyViewControls,setView})',
  context
);
const fetchCalls = [], viewFetches = [];
context.fetch = requestPath => {
  viewFetches.push(requestPath);
  return new Promise(() => {});
};
applyViewControls();
assert.deepEqual([viewDashboard, viewConsole, viewSettings].map(button => button.classList.contains('active')), [false, false, true]);
assert.equal(viewTitle.textContent, ' / Settings');
function viewState(next) {
  setView(next); applyViewControls();
  return {cards:cards.hidden, refresh:refresh.hidden, nav:consoleNav.hidden, panel:panel.hidden,
    dashboardOnly:dashboardOnly.hidden, consoleOnly:consoleOnly.hidden, title:viewTitle.textContent,
    active:[viewDashboard,viewConsole,viewSettings].map(button=>button.classList.contains('active')),
    stored:stored.get('camoai_view')};
}
assert.deepEqual(viewState('dashboard'), {cards:false, refresh:false, nav:true, panel:true, dashboardOnly:false, consoleOnly:true, title:' / Dashboard', active:[true, false, false], stored:'dashboard'});
assert.deepEqual(viewState('console'), {cards:true, refresh:false, nav:false, panel:false, dashboardOnly:true, consoleOnly:false, title:' / Local console', active:[false, true, false], stored:'console'});
assert.deepEqual(viewState('settings'), {cards:true, refresh:true, nav:true, panel:false, dashboardOnly:true, consoleOnly:true, title:' / Settings', active:[false, false, true], stored:'settings'});
assert.equal(viewFetches.length, 3);
const fetchBeforeNoopView = viewFetches.length;
setView('settings'); setView('invalid-view');
assert.equal(stored.get('camoai_view'), 'settings');
assert.equal(viewFetches.length, fetchBeforeNoopView);
context.fetch = async (requestPath, options = {}) => {
  fetchCalls.push({path: requestPath, method: options.method || 'GET', body: options.body ? JSON.parse(options.body) : undefined});
  return {ok: true, status: 200, json: async () => ({saved: true, restart_required: ['server']})};
};

const expected = [
  {name: 'Audit', path: '/audit', renderer: 'events', list: true, modeFilter: true, wouldFilter: true},
  {name: 'Detections', path: null, renderer: 'categories'},
  {name: 'Live logs', path: '/logs', renderer: 'logs', list: true, modeFilter: true, refresh: true},
  {name: 'Metrics', path: '/metrics', renderer: 'raw'},
  {name: 'Discovery', path: '/discovery/findings', renderer: 'findings', list: true},
  {name: 'Recommendations', path: '/discovery/recommendations', renderer: 'recommendations'},
  {name: 'Inspector', path: null, renderer: 'inspector'}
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
const nav = html.match(/<nav[^>]*>(.*?)<\/nav>/s)[1];
const navLabels = [...nav.matchAll(/<button>([^<]+)<\/button>/g)].map(match => match[1]);
assert.deepEqual(navLabels, Array.from(TABS, tab => tab.name));
const viewButtons = [...html.matchAll(/<button id="?view-[a-z]+"?[^>]*>([^<]+)<\/button>/g)].map(match => match[1]);
assert.deepEqual(viewButtons, ['Dashboard', 'Local console', 'Settings']);
assert.match(html, /<label class=dashboard-only>Chart window/);
assert.match(html, /<label class=console-only>Rows per page/);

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

renderSettings({values: {enforcement: 'shadow', 'cache.enabled': false}, restart_required: ['server', 'management']});
assert.equal(restartButton.hidden, false);
assert.match(restartButton.title, /Restart required to apply: server, management/);
renderSettings({values: {enforcement: 'shadow', 'cache.enabled': false}});
assert.equal(restartButton.hidden, true);
assert.match(renderedText(panel), /Editable configuration/);
assert.match(renderedText(panel), /management password cannot be changed/);
assert.match(renderedText(panel), /Enforcement/);
assert.match(renderedText(panel), /Log file path/);
assert.match(renderedText(panel), /Max connections/);
assert.match(renderedText(panel), /Max concurrent requests/);
assert.match(renderedText(panel), /Negative caching/);
assert.match(renderedText(panel), /Cache max entries/);
assert.match(renderedText(panel), /Max workers per request/);
assert.match(renderedText(panel), /Management log console/);
assert.match(renderedText(panel), /Max header bytes/);
assert.match(renderedText(panel), /Max SSE event bytes/);
assert.match(renderedText(panel), /Single-flight coalescing/);
assert.match(renderedText(panel), /Cache shards/);
assert.match(renderedText(panel), /Work stealing/);
assert.match(renderedText(panel), /Reserved workers/);
assert.match(renderedText(panel), /Parallel strategy/);
assert.match(renderedText(panel), /Include timings/);
for (const title of ['General', 'Server', 'Timeouts', 'Cache', 'Parallelism', 'Management']) assert.match(renderedText(panel), new RegExp(title));
assert.match(html, /id=view-settings/);
assert.match(html, /id=restart-required[^>]*class=restart-required-toggle/);
assert.match(html, /id=restart-required[^>]*hidden/);
assert.match(css, /\.restart-required-toggle\{[^}]*animation:restart-pulse/);
let settingsForm = panel.children.find(child => child.tag === 'form');
let settingsGroups = settingsForm.children.filter(child => child.tag === 'details');
assert.equal(settingsGroups.length, 15);
assert.equal(settingsGroups.reduce((total, group) => total + group.children.find(child => child.className === 'settings-fields').children.length, 0), 145);
const groupTitle = group => group.children.find(child => child.className === 'settings-group-title').children[0].textContent;
const groupByTitle = (groups, title) => groups.find(group => groupTitle(group) === title);
assert.deepEqual(settingsGroups.map(groupTitle), ['General', 'Cache', 'Encoded & Credentials', 'Entropy & Discovery', 'Jobs & Notifications', 'JSON Context', 'Management', 'NER', 'Parallelism', 'Privacy', 'Pseudonyms & Restore', 'Routing', 'Rules & Allowlist', 'Server', 'Timeouts']);
assert.ok(settingsGroups.every(group => group.open === true));
groupByTitle(settingsGroups, 'Server').open = false;
groupByTitle(settingsGroups, 'Server').ontoggle();
assert.equal(JSON.parse(stored.get('camoai_settings_groups')).Server, false);
renderSettings({values: {enforcement: 'shadow', 'cache.enabled': false}});
settingsForm = panel.children.find(child => child.tag === 'form');
settingsGroups = settingsForm.children.filter(child => child.tag === 'details');
assert.equal(groupByTitle(settingsGroups, 'General').open, true);
assert.equal(groupByTitle(settingsGroups, 'Server').open, false);
const searchWrap = settingsForm.children.find(child => child.className === 'settings-search');
const searchInput = searchWrap.children[0];
const suggestions = searchWrap.children[1];
searchInput.value = 'server.workers'; searchInput.oninput();
assert.equal(suggestions.hidden, false);
assert.equal(suggestions.children.length, 1);
const workerSuggestion = suggestions.children[0];
assert.equal(workerSuggestion.className, 'settings-suggestion');
const suggestionInfo = workerSuggestion.children.find(child => child.className === 'settings-suggestion-info');
assert.match(suggestionInfo.textContent, /Number of HTTP worker threads/);
const workerControlForSearch = groupByTitle(settingsGroups, 'Server').children.find(child => child.className === 'settings-fields').children
  .find(label => label.children[0].children[0].textContent === 'Server workers').children[1];
let focused = 0, scrolled = 0;
workerControlForSearch.focus = () => {focused += 1};
workerControlForSearch.scrollIntoView = () => {scrolled += 1};
workerSuggestion.onclick();
assert.equal(groupByTitle(settingsGroups, 'Server').open, true);
assert.equal(JSON.parse(stored.get('camoai_settings_groups')).Server, true);
assert.equal(focused, 1);
assert.equal(scrolled, 1);
assert.equal(suggestions.hidden, true);

renderSettings({values: {enforcement: 'enforce', 'server.workers': 4, 'cache.ttl_seconds': 60}});
settingsForm = panel.children.find(child => child.tag === 'form');
settingsGroups = settingsForm.children.filter(child => child.tag === 'details');
const settingsActions = settingsForm.children.find(child => child.className === 'settings-actions');
const saveAll = settingsActions.children.find(child => child.tag === 'button');
const saveResult = settingsActions.children.find(child => child.className === 'settings-result');
assert.equal(saveAll.textContent, 'Save changes');
assert.equal(saveAll.disabled, true);
const summaryOrder = group => group.children.find(child => child.className === 'settings-group-title').children.map(child => child.className || child.tag);
assert.ok(settingsGroups.every(group => summaryOrder(group).join(',') === 'strong,settings-group-save,settings-group-count'));
const groupSaveIcon = group => group.children.find(child => child.className === 'settings-group-title')
  .children.find(child => child.className === 'settings-group-save');
const settingsControl = (group, labelText) => {
  const grid = group.children.find(child => child.className === 'settings-fields');
  const label = grid.children.find(child => child.children[0] && child.children[0].children && child.children[0].children[0] && child.children[0].children[0].textContent === labelText);
  return label.children[1];
};
const infoIcons = settingsGroups.flatMap(group => group.children.find(child => child.className === 'settings-fields').children)
  .flatMap(label => label.children[0].children).filter(child => child.className === 'settings-info');
assert.equal(infoIcons.length, 144);
assert.ok(infoIcons.every(icon => icon.tag === 'span' && icon.textContent === 'i' && icon.tabIndex === 0 && icon.attributes['data-tooltip'].length > 10 && icon.attributes['aria-label'].includes(icon.attributes['data-tooltip'])));
const parallelStrategyLabel = groupByTitle(settingsGroups, 'Parallelism').children.find(child => child.className === 'settings-fields').children
  .find(label => label.children[0].children[0].textContent === 'Parallel strategy');
assert.match(parallelStrategyLabel.children[0].children[1].attributes['data-tooltip'], /serial:.*lpt:.*adaptive:/);
const serverPortLabel = groupByTitle(settingsGroups, 'Server').children.find(child => child.className === 'settings-fields').children
  .find(label => label.children[0].children[0].textContent === 'Server port');
assert.equal(serverPortLabel.children[0].children.length, 1);
assert.match(css, /\.settings-info:hover::after,\.settings-info:focus-visible::after\{opacity:1;visibility:visible\}/);
assert.doesNotMatch(css, /\.settings-info:focus::after/);
assert.match(css, /\.settings-field-label\{[^}]*justify-content:space-between/);
assert.match(css, /\.settings-info::after\{[^}]*right:17px;top:50%;transform:translateY\(-50%\);width:calc\(100% - 17px\)/);
assert.ok(settingsGroups.every(group => groupSaveIcon(group).hidden === true));
const generalGroup = groupByTitle(settingsGroups, 'General');
const serverGroup = groupByTitle(settingsGroups, 'Server');
const cacheGroup = groupByTitle(settingsGroups, 'Cache');
const generalControl = settingsControl(generalGroup, 'Enforcement');
const serverControl = settingsControl(serverGroup, 'Server workers');
const cacheControl = settingsControl(cacheGroup, 'Cache TTL (s)');
serverControl.value = '8';
serverControl.oninput();
assert.equal(saveAll.disabled, false);
assert.equal(groupSaveIcon(serverGroup).hidden, false);
assert.equal(groupSaveIcon(cacheGroup).hidden, true);
cacheControl.value = '120';
cacheControl.oninput();
generalControl.value = 'shadow';
generalControl.onchange();
assert.equal(groupSaveIcon(serverGroup).hidden, false);
assert.equal(groupSaveIcon(cacheGroup).hidden, false);
assert.equal(groupSaveIcon(generalGroup).hidden, false);
const cancelEvent = {preventDefault() {}, stopPropagation() {}};
await groupSaveIcon(serverGroup).onclick(cancelEvent);
assert.equal(fetchCalls.length, 1);
assert.deepEqual(fetchCalls[0], {path: '/settings', method: 'POST', body: {'server.workers': 8}});
assert.equal(groupSaveIcon(serverGroup).hidden, true);
assert.equal(saveAll.disabled, false);
assert.equal(restartButton.hidden, false);
assert.match(restartButton.title, /server/);
assert.equal(groupSaveIcon(cacheGroup).hidden, false);
assert.equal(groupSaveIcon(generalGroup).hidden, false);
assert.match(saveResult.textContent, /Saved Server group\./);
await settingsForm.onsubmit(cancelEvent);
assert.equal(fetchCalls.length, 2);
assert.deepEqual(fetchCalls[1], {path: '/settings', method: 'POST', body: {enforcement: 'shadow', 'cache.ttl_seconds': 120}});
assert.ok(settingsGroups.every(group => groupSaveIcon(group).hidden === true));
assert.equal(saveAll.disabled, true);
assert.match(saveResult.textContent, /^Saved\./);

renderSettings({values: {'entropy.min_bits': 4.5, 'privacy.ocr.command': ['tesseract', '{input}'], 'credentials.fields': ['password']}});
settingsForm = panel.children.find(child => child.tag === 'form');
settingsGroups = settingsForm.children.filter(child => child.tag === 'details');
const floatSaveAll = settingsForm.children.find(child => child.className === 'settings-actions').children.find(child => child.tag === 'button');
const floatResult = settingsForm.children.find(child => child.className === 'settings-actions').children.find(child => child.className === 'settings-result');
assert.equal(floatSaveAll.disabled, true);
const entropyGroup = groupByTitle(settingsGroups, 'Entropy & Discovery');
const privacyGroup = groupByTitle(settingsGroups, 'Privacy');
const encodedGroup = groupByTitle(settingsGroups, 'Encoded & Credentials');
assert.equal(settingsControl(entropyGroup, 'Entropy min bits').type, 'number');
assert.equal(settingsControl(entropyGroup, 'Entropy min bits').step, 'any');
assert.equal(settingsControl(privacyGroup, 'OCR command').tag, 'textarea');
const minBits = settingsControl(entropyGroup, 'Entropy min bits');
minBits.value = '4.50'; minBits.oninput();
assert.equal(floatSaveAll.disabled, true);
minBits.value = '0'; minBits.oninput();
await settingsForm.onsubmit(cancelEvent);
assert.equal(floatSaveAll.disabled, false);
assert.equal(fetchCalls.length, 2);
assert.match(floatResult.textContent, /must be greater than 0/);
minBits.value = '4.25'; minBits.oninput();
const ocrCommand = settingsControl(privacyGroup, 'OCR command');
ocrCommand.value = '{bad'; ocrCommand.oninput();
await settingsForm.onsubmit(cancelEvent);
assert.equal(fetchCalls.length, 2);
assert.match(floatResult.textContent, /Invalid JSON for OCR command/);
ocrCommand.value = '["tesseract", "{input}", "--psm", "6"]'; ocrCommand.oninput();
await settingsForm.onsubmit(cancelEvent);
assert.equal(fetchCalls.length, 3);
assert.deepEqual(fetchCalls[2].body, {'entropy.min_bits': 4.25, 'privacy.ocr.command': ['tesseract', '{input}', '--psm', '6']});
assert.equal(floatSaveAll.disabled, true);
assert.equal(ocrCommand.value, JSON.stringify(['tesseract', '{input}', '--psm', '6'], null, 2));

// Browser-local General settings
renderSettings({values: {enforcement: 'enforce'}});
settingsForm = panel.children.find(child => child.tag === 'form');
settingsGroups = settingsForm.children.filter(child => child.tag === 'details');
const browserGeneral = groupByTitle(settingsGroups, 'General');
assert.match(renderedText(browserGeneral), /Browser-local/);
assert.match(renderedText(browserGeneral), /Browser only/);
const browserLabels = browserGeneral.children.find(child => child.className === 'settings-fields').children
  .filter(label => String(label.className).includes('settings-field-browser'));
assert.equal(browserLabels.length, 5);
assert.ok(browserLabels.every(label => renderedText(label).includes('Browser-local')));
const timeoutControl = settingsControl(browserGeneral, 'Session timeout (min)');
assert.equal(timeoutControl.type, 'number');
assert.equal(timeoutControl.min, '0');
assert.equal(timeoutControl.max, '15');
assert.equal(timeoutControl.value, '15');
const themeControl = settingsControl(browserGeneral, 'Theme');
assert.equal(themeControl.tag, 'select');
assert.deepEqual(themeControl.children.map(option => option.value), ['system', 'light', 'dark']);
assert.equal(themeControl.value, 'system');
const defaultViewControl = settingsControl(browserGeneral, 'Default view');
assert.equal(defaultViewControl.tag, 'select');
assert.deepEqual(defaultViewControl.children.map(option => option.value), ['last', 'dashboard', 'console', 'settings']);
assert.equal(defaultViewControl.value, 'last');
const refreshControl = settingsControl(browserGeneral, 'Default auto-refresh');
assert.equal(refreshControl.tag, 'select');
assert.deepEqual(refreshControl.children.map(option => option.value), ['0', '1000', '2000', '5000', '10000', '30000']);
assert.equal(refreshControl.value, '2000');
const pageSizeControl = settingsControl(browserGeneral, 'List page size');
assert.equal(pageSizeControl.tag, 'select');
assert.deepEqual(pageSizeControl.children.map(option => option.value), ['10', '25', '50', '100', '250']);
assert.equal(pageSizeControl.value, '25');
const serverGroupFields = groupByTitle(settingsGroups, 'Server');
for (const [label, type, min, max] of [
  ['Server host', 'text', undefined, undefined],
  ['Keep-alive timeout (s)', 'number', '1', '3600'],
  ['Keep-alive max requests', 'number', '0', '10000'],
  ['Upstream max attempts', 'number', '1', '8'],
  ['Upstream retry backoff (ms)', 'number', '0', '10000'],
  ['Shutdown grace (s)', 'number', '0', '600'],
  ['Overload Retry-After (s)', 'number', '0', '3600']
]) {
  const control = settingsControl(serverGroupFields, label);
  assert.equal(control.type, type, label);
  if (min !== undefined) assert.equal(control.min, min, label);
  if (max !== undefined) assert.equal(control.max, max, label);
}
const browserActions = settingsForm.children.find(child => child.className === 'settings-actions');
const browserSaveAll = browserActions.children.find(child => child.tag === 'button');
const browserResult = browserActions.children.find(child => child.className === 'settings-result');
const browserGeneralSave = groupSaveIcon(browserGeneral);
assert.equal(browserSaveAll.disabled, true);
assert.equal(browserGeneralSave.hidden, true);
timeoutControl.value = '12'; timeoutControl.oninput();
themeControl.value = 'light'; themeControl.onchange();
defaultViewControl.value = 'settings'; defaultViewControl.onchange();
refreshControl.value = '10000'; refreshControl.onchange();
pageSizeControl.value = '100'; pageSizeControl.onchange();
assert.equal(browserSaveAll.disabled, false);
assert.equal(browserGeneralSave.hidden, false);
const fetchBeforeBrowserSave = fetchCalls.length;
await browserGeneralSave.onclick(cancelEvent);
assert.equal(fetchCalls.length, fetchBeforeBrowserSave);
assert.equal(stored.get('camoai_idle_minutes'), '12');
assert.equal(stored.get('camoai_theme'), 'light');
assert.equal(stored.get('camoai_start_view'), 'settings');
assert.equal(stored.get('camoai_refresh_ms'), '10000');
assert.equal(stored.get('camoai_page_size'), '100');
assert.match(browserResult.textContent, /Saved General in this browser\./);
assert.equal(browserSaveAll.disabled, true);
assert.equal(browserGeneralSave.hidden, true);

renderSettings({values: {enforcement: 'enforce'}});
settingsForm = panel.children.find(child => child.tag === 'form');
settingsGroups = settingsForm.children.filter(child => child.tag === 'details');
const validationForm = settingsForm;
const validationGeneral = groupByTitle(settingsGroups, 'General');
const validationTimeout = settingsControl(validationGeneral, 'Session timeout (min)');
const validationResult = validationForm.children.find(child => child.className === 'settings-actions')
  .children.find(child => child.className === 'settings-result');
validationTimeout.value = '16'; validationTimeout.oninput();
const fetchBeforeInvalid = fetchCalls.length;
await validationForm.onsubmit(cancelEvent);
assert.equal(fetchCalls.length, fetchBeforeInvalid);
assert.match(validationResult.textContent, /Session timeout \(min\) must be between 0 and 15/);
assert.equal(stored.get('camoai_idle_minutes'), '12');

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