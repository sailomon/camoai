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
function findNode(root, predicate) {
  if (!root) return null;
  if (predicate(root)) return root;
  for (const child of root.children || []) {
    const found = findNode(child, predicate);
    if (found) return found;
  }
  return null;
}
function findButton(label) {
  return findNode(panel, node => node.tag === 'button' && node.textContent === label);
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
const navButtons = Array.from({length: 8}, () => element('button'));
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
const {TABS, listQueryFor, render, renderCards, renderCategories, renderRecommendations, renderSettings, applyViewControls, setView, disconnect, openTraceEvent, loadTraceEvents, setKeyForTest, diagnoseState} = vm.runInNewContext(
  source + '\n({TABS,listQueryFor:(mode,would,index)=>{eventMode=mode;wouldDecision=would;tab=index;return listQuery()},render:(index,data)=>{view=\'console\';applyViewControls();tab=index;page=0;for(const k in filterState)delete filterState[k];show(data,0)},renderCards,renderCategories,renderRecommendations,renderSettings,applyViewControls,setView,disconnect,openTraceEvent,loadTraceEvents,setKeyForTest:value=>{key=value},diagnoseState:()=>({mode:diagnoseMode,draft:diagnoseDraft,dryRun:diagnoseDryRunResult,doctorResults,traceEvents,traceEventsLoaded,traceEventsLoading,traceEventsError,traceSelectedKey,traceEventFallback,doctorRunning,doctorError,traceSource,doctorSource,doctorSummary,doctorScope,doctorTrace,doctorUnsupported,doctorFallbackStatus})})',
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
  {name: 'Inspector', path: null, renderer: 'inspector'},
  {name: 'Diagnose', path: null, renderer: 'diagnose'}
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

// Edits made while a save is in flight stay dirty and are not overwritten by the saved response.
{
  renderSettings({values: {enforcement: 'enforce', 'privacy.ocr.command': ['tesseract', '{input}'], 'credentials.fields': ['password']}});
  const delayedForm = panel.children.find(child => child.tag === 'form');
  const delayedGroups = delayedForm.children.filter(child => child.tag === 'details');
  const delayedGeneral = groupByTitle(delayedGroups, 'General');
  const delayedEncoded = groupByTitle(delayedGroups, 'Encoded & Credentials');
  const delayedEnforcement = settingsControl(delayedGeneral, 'Enforcement');
  const delayedOcr = settingsControl(groupByTitle(delayedGroups, 'Privacy'), 'OCR command');
  delayedEnforcement.value = 'passthrough'; delayedEnforcement.onchange();
  delayedOcr.value = '["one"]'; delayedOcr.oninput();
  let releaseSave;
  context.fetch = (requestPath, options = {}) => {
    fetchCalls.push({path: requestPath, method: options.method || 'GET', body: options.body ? JSON.parse(options.body) : undefined});
    return new Promise(resolve => {releaseSave = () => resolve({ok: true, status: 200, json: async () => ({saved: true, restart_required: []})});});
  };
  const beforeDelayedSave = fetchCalls.length;
  const pendingSave = delayedForm.onsubmit(cancelEvent);
  assert.equal(fetchCalls.length, beforeDelayedSave + 1);
  assert.deepEqual(fetchCalls.at(-1).body, {enforcement: 'passthrough', 'privacy.ocr.command': ['one']});
  delayedEnforcement.value = 'shadow'; delayedEnforcement.onchange();
  delayedOcr.value = '["two"]'; delayedOcr.oninput();
  releaseSave();
  await pendingSave;
  assert.equal(fetchCalls.length, beforeDelayedSave + 1);
  assert.equal(delayedEnforcement.value, 'shadow');
  assert.equal(delayedOcr.value, '["two"]');
  assert.ok(renderedText(delayedGroups.find(group => group === delayedGeneral)).length > 0);
  const delayedSaveAll = delayedForm.children.find(child => child.className === 'settings-actions').children.find(child => child.tag === 'button');
  const delayedResult = delayedForm.children.find(child => child.className === 'settings-actions').children.find(child => child.className === 'settings-result');
  assert.equal(delayedSaveAll.disabled, false);
  assert.equal(groupSaveIcon(delayedGeneral).hidden, false);
  assert.equal(groupSaveIcon(delayedEncoded).hidden, true);
  assert.match(delayedResult.textContent, /^Saved and reloaded\./);
}

// Restoring built-in credential fields explicitly sends null instead of an invalid empty array.
{
  context.fetch = async (requestPath, options = {}) => {
    fetchCalls.push({path: requestPath, method: options.method || 'GET', body: options.body ? JSON.parse(options.body) : undefined});
    return {ok: true, status: 200, json: async () => ({saved: true, restart_required: []})};
  };
  renderSettings({values: {'credentials.fields': ['password']}});
  const restoreForm = panel.children.find(child => child.tag === 'form');
  const restoreGroups = restoreForm.children.filter(child => child.tag === 'details');
  const restoreEncoded = groupByTitle(restoreGroups, 'Encoded & Credentials');
  const restoreControl = settingsControl(restoreEncoded, 'Credential fields');
  const restoreButton = findNode(restoreEncoded, node => node.tag === 'button' && node.textContent === 'Restore default');
  assert.ok(restoreButton, 'restore default button rendered');
  const beforeRestore = fetchCalls.length;
  await restoreButton.onclick(cancelEvent);
  assert.equal(fetchCalls.length, beforeRestore + 1);
  assert.deepEqual(fetchCalls.at(-1).body, {'credentials.fields': null});
  assert.equal(restoreControl.value, '');
  assert.equal(groupSaveIcon(restoreEncoded).hidden, true);
  const restoreResult = restoreForm.children.find(child => child.className === 'settings-actions').children.find(child => child.className === 'settings-result');
  assert.match(restoreResult.textContent, /Saved Encoded & Credentials group and reloaded\./);

  renderSettings({values: {'credentials.fields': ['password']}});
  const emptyForm = panel.children.find(child => child.tag === 'form');
  const emptyGroups = emptyForm.children.filter(child => child.tag === 'details');
  const emptyControl = settingsControl(groupByTitle(emptyGroups, 'Encoded & Credentials'), 'Credential fields');
  emptyControl.value = ''; emptyControl.oninput();
  await emptyForm.onsubmit(cancelEvent);
  assert.deepEqual(fetchCalls.at(-1).body, {'credentials.fields': null});

  renderSettings({values: {}});
  const defaultForm = panel.children.find(child => child.tag === 'form');
  const defaultGroups = defaultForm.children.filter(child => child.tag === 'details');
  const defaultEncoded = groupByTitle(defaultGroups, 'Encoded & Credentials');
  assert.equal(settingsControl(defaultEncoded, 'Credential fields').value, '');
  const defaultButton = findNode(defaultEncoded, node => node.tag === 'button' && node.textContent === 'Restore default');
  const beforeDefaultClick = fetchCalls.length;
  await defaultButton.onclick(cancelEvent);
  assert.equal(fetchCalls.length, beforeDefaultClick);
}

// Browser-local General settings
renderSettings({values: {enforcement: 'enforce'}});
settingsForm = panel.children.find(child => child.tag === 'form');
settingsGroups = settingsForm.children.filter(child => child.tag === 'details');
const browserGeneral = groupByTitle(settingsGroups, 'General');
assert.doesNotMatch(renderedText(browserGeneral), /Browser-local/);
assert.match(renderedText(browserGeneral), /Browser only/);
const browserLabels = browserGeneral.children.find(child => child.className === 'settings-fields').children
  .filter(label => String(label.className).includes('settings-field-browser'));
assert.equal(browserLabels.length, 5);
assert.ok(browserLabels.every(label => !renderedText(label).includes('Browser-local')));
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

// Diagnose / Trace feature
const diagnoseIndex = TABS.findIndex(tab => tab.renderer === 'diagnose');
assert.equal(diagnoseIndex, 7);
render(diagnoseIndex, {});
let diagnoseText = renderedText(panel);
assert.match(diagnoseText, /^Diagnose/);
assert.ok(findButton('Self-test'));
assert.ok(findButton('Request trace'));
assert.ok(findButton('Run Doctor'));
assert.match(diagnoseText, /synthetic dry-run self-test/);
assert.match(diagnoseText, /does not test upstream forwarding, restore, SSE\/WebSocket, retries, cache/);
assert.match(diagnoseText, /Privacy:/);

const auditEvent = {
  request_id: 'req-42', timestamp: 1700000000000, provider: 'openai', model: 'gpt-4o', effort: 'high',
  protocol: 'chat', transport: 'http', mode: 'shadow', decision: 'allowed', would_decision: 'blocked',
  would_actions: {masked: 0, redacted: 0, blocked: 1, flagged: 0}, would_route_provider: 'openai',
  rules: {builtin: 5, custom: 1, ner: 2, total: 8}, cache_hits: 3, cache_misses: 2, cache_waits: 1,
  detections: {email: 2}, actions: {masked: 1, redacted: 1}, upstream_attempts: 2,
  upstream_backoff_ms: 250, upstream_ms: 80.5, processing_ms: 12.25, duration_ms: 93.75,
  status: 429, error_code: 'rate_limited', shadow_errors: 1
};
const auditFetches = [];
context.fetch = async requestPath => {
  auditFetches.push(requestPath);
  return {ok: true, status: 200, json: async () => ({events: [auditEvent]})};
};
await findButton('Request trace').onclick();
diagnoseText = renderedText(panel);
assert.ok(auditFetches.some(requestPath => requestPath === '/traces?limit=100'), 'trace picker fetch');
assert.equal(diagnoseState().traceSource, 'traces');
assert.match(diagnoseText, /Recent requests/);
assert.match(diagnoseText, /#req-42/);
assert.match(diagnoseText, /Request trace/);
assert.match(diagnoseText, /Shadow mode forwarded the original request unchanged\. Would-be decision: blocked\./);
assert.match(diagnoseText, /duration_ms\s+93\.75/);
assert.match(diagnoseText, /processing_ms\s+12\.25/);
assert.match(diagnoseText, /upstream_ms\s+80\.5/);
assert.match(diagnoseText, /upstream_attempts\s+2/);
assert.match(diagnoseText, /upstream_backoff_ms\s+250/);
assert.match(diagnoseText, /Privacy: the backend stores no prompt text/);
const traceStageTitles = ['Request metadata & routing', 'Cache', 'Policy, detection, rules & actions',
  'Decision & outcome', 'Upstream attempts, backoff & timing', 'Shadow, error & status'];
const traceStagePositions = traceStageTitles.map(title => diagnoseText.indexOf(title));
assert.ok(traceStagePositions.every(position => position >= 0), 'all trace stages rendered');
assert.ok(traceStagePositions.every((position, index) => index === 0 || position > traceStagePositions[index - 1]), 'trace stage order');
assert.doesNotMatch(diagnoseText, /\b(?:NaN|undefined|null)\b/);

// /traces primary exposes trace-only fields honestly without inventing omitted values.
resetDiagnoseForTest();
render(diagnoseIndex, {});
const traceFetches = [];
const traceOnlyEvent = {
  request_id: 'trace-7', timestamp: 1700000000000, mode: 'enforce', provider: 'openai',
  protocol: 'chat', transport: 'http', status: 200, decision: 'masked',
  stages: {mask_ms: 1.25, restore_ms: 0.75}, duration_ms: 4.5,
  restore: {supported: true, enabled: true, applied: true, verified: true, reversible_verified: true,
    masked_tokens: 2, redacted_values: 0, irreversible_redactions: false},
  passthrough: false, restore_verified: true, would_decision: 'masked',
  would_actions: {masked: 1, redacted: 0}, cache: {hits: 1, misses: 2, waits: 0},
  detections: {email: 1}, actions: {masked: 1, redacted: 0}
};
context.fetch = async requestPath => {
  traceFetches.push(requestPath);
  return {ok: true, status: 200, json: async () => ({events: [traceOnlyEvent]})};
};
await findButton('Request trace').onclick();
diagnoseText = renderedText(panel);
assert.deepEqual(traceFetches, ['/traces?limit=100']);
assert.equal(diagnoseState().traceSource, 'traces');
assert.match(diagnoseText, /Source: recorded \/traces metadata/);
assert.match(diagnoseText, /mode\s+enforce/);
assert.match(diagnoseText, /stages\s+mask_ms: 1\.25, restore_ms: 0\.75/);
assert.match(diagnoseText, /status\s+200/);
assert.match(diagnoseText, /passthrough\s+no/);
assert.match(diagnoseText, /cache_hits\s+1/);
assert.match(diagnoseText, /cache_misses\s+2/);
assert.match(diagnoseText, /cache_waits\s+0/);
assert.match(diagnoseText, /would_decision\s+masked/);
assert.match(diagnoseText, /would_actions\s+masked: 1, redacted: 0/);
assert.match(diagnoseText, /restore\s+enabled: yes, supported: yes/);
assert.match(diagnoseText, /Restore verified: reversible masked tokens were restored/);
assert.doesNotMatch(diagnoseText, /\b(?:NaN|undefined|null)\b/);

// Omitted trace fields render as "not reported"; management dry-run IDs are labeled clearly.
resetDiagnoseForTest();
render(diagnoseIndex, {});
context.fetch = async () => ({ok: true, status: 200, json: async () => ({events: [
  {request_id: 'inspect-12', timestamp: 1700000000000, provider: 'dry-run', decision: 'masked'},
  {request_id: 'doctor-3', timestamp: 1700000001000, provider: 'dry-run', decision: 'allowed'}
]})});
await findButton('Request trace').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /management dry-run #doctor-3/);
assert.match(diagnoseText, /management dry-run #inspect-12/);
assert.match(diagnoseText, /Management dry-run trace \(#doctor-3\)/);
assert.match(diagnoseText, /Allowed: no blocking, masking, or redaction action would be applied\. This local dry run did not send a request upstream\./);
assert.doesNotMatch(diagnoseText, /forwarded upstream/);
const dryRunTraceSelect = findNode(panel, node => node.tag === 'select' && String(node.className).includes('trace-select'));
const inspectOption = dryRunTraceSelect.children.find(option => option.textContent.includes('inspect-12'));
assert.ok(inspectOption, 'inspect dry-run option rendered');
dryRunTraceSelect.value = inspectOption.value;
dryRunTraceSelect.onchange();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /Management dry-run trace \(#inspect-12\)/);
assert.match(diagnoseText, /Sensitive data would be masked\. This local dry run did not send a request upstream\./);
assert.doesNotMatch(diagnoseText, /forwarded upstream/);
assert.match(diagnoseText, /stages\s+not reported/);
assert.match(diagnoseText, /passthrough\s+not reported/);
assert.match(diagnoseText, /restore\s+not reported/);
assert.match(diagnoseText, /restore_verification\s+not reported/);
assert.match(diagnoseText, /Restore verification: not reported by the server\./);
assert.doesNotMatch(diagnoseText, /\b(?:NaN|undefined|null)\b/);

// Blocked /traces rows report restore as blocked without needing restore.reason; shadow rows are never marked blocked.
resetDiagnoseForTest();
render(diagnoseIndex, {});
context.fetch = async () => ({ok: true, status: 200, json: async () => ({events: [
  {request_id: 'blocked-trace', timestamp: 1700000000000, provider: 'internal', decision: 'blocked',
    restore: {enabled: true, masked_tokens: 1, redacted_values: 0, irreversible_redactions: false}}
]})});
await findButton('Request trace').onclick();
diagnoseText = renderedText(panel);
const blockedRestore = findNode(panel, node => String(node.className).includes('diagnose-restore'));
assert.match(renderedText(blockedRestore), /Restore not verified: the request was blocked by policy/);
assert.match(diagnoseText, /restore_verification\s+Restore not verified: the request was blocked by policy/);

resetDiagnoseForTest();
render(diagnoseIndex, {});
context.fetch = async () => ({ok: true, status: 200, json: async () => ({events: [
  {request_id: 'shadow-trace', timestamp: 1700000000000, provider: 'internal', mode: 'shadow', decision: 'allowed',
    would_decision: 'blocked', restore: {supported: true, enabled: true, applied: true, verified: true,
      reversible_verified: true, masked_tokens: 1, redacted_values: 0, irreversible_redactions: false}}
]})});
await findButton('Request trace').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /Shadow mode forwarded the original request unchanged\. Would-be decision: blocked\./);
assert.match(diagnoseText, /Restore verified: reversible masked tokens were restored/);
assert.doesNotMatch(diagnoseText, /Restore not verified: the request was blocked by policy/);

// /traces 404/405 falls back to /audit and states the fallback honestly.
for (const status of [404, 405]) {
  resetDiagnoseForTest();
  render(diagnoseIndex, {});
  const fallbackPaths = [];
  context.fetch = async requestPath => {
    fallbackPaths.push(requestPath);
    if (requestPath === '/traces?limit=100') return {ok: false, status, json: async () => ({})};
    return {ok: true, status: 200, json: async () => ({events: [
      {request_id: 'audit-fallback-' + status, timestamp: 1700000000000, provider: 'internal', decision: 'blocked'}
    ]})};
  };
  await findButton('Request trace').onclick();
  assert.deepEqual(fallbackPaths, ['/traces?limit=100', '/audit?limit=100']);
  assert.equal(diagnoseState().traceSource, 'audit');
  diagnoseText = renderedText(panel);
  assert.match(diagnoseText, /\/traces is unavailable \(HTTP 404\/405\); falling back to events reconstructed from \/audit metadata/);
  assert.ok(diagnoseText.includes('#' + 'audit-fallback-' + status));
  assert.match(diagnoseText, /Blocked by policy: the request did not reach an upstream provider\./);
}

// A non-404 /traces error does not silently fall back; fallback malformed /audit is reported.
resetDiagnoseForTest();
render(diagnoseIndex, {});
const noFallbackPaths = [];
context.fetch = async requestPath => {
  noFallbackPaths.push(requestPath);
  return {ok: false, status: 500, json: async () => ({error: {message: 'traces disabled'}})};
};
await findButton('Request trace').onclick();
assert.deepEqual(noFallbackPaths, ['/traces?limit=100']);
assert.match(renderedText(panel), /Could not load recent trace events: traces disabled/);
assert.equal(diagnoseState().traceSource, '');

resetDiagnoseForTest();
render(diagnoseIndex, {});
context.fetch = async requestPath => requestPath === '/traces?limit=100'
  ? {ok: false, status: 404, json: async () => ({})}
  : {ok: true, status: 200, json: async () => null};
await findButton('Request trace').onclick();
assert.match(renderedText(panel), /Could not load recent trace events: Malformed \/audit response: events list missing\./);

// Audit row Trace action opens Diagnose Request trace and is honest about omitted fields.
render(0, {events: [{request_id: 'req-omit', timestamp: 1700000000000, provider: 'internal', decision: 'blocked'}], pages: 1, total: 1});
await findButton('Trace').onclick();
diagnoseText = renderedText(panel);
assert.ok(navButtons[diagnoseIndex].classList.contains('active'));
assert.match(diagnoseText, /Request trace/);
assert.match(diagnoseText, /req-omit/);
assert.match(diagnoseText, /Blocked by policy: the request did not reach an upstream provider\./);
assert.match(diagnoseText, /cache_hits\s+not reported/);
assert.match(diagnoseText, /status\s+not reported/);
assert.match(diagnoseText, /duration_ms\s+not reported/);
assert.match(diagnoseText, /not reported/);
assert.doesNotMatch(diagnoseText, /\b(?:NaN|undefined|null)\b/);

// Live logs row Trace action also opens Request trace.
render(2, {events: [{request_id: 'log-1', timestamp: 1700000000000, provider: 'internal', level: 'warn', message: 'Request blocked'}], pages: 1, total: 1});
await findButton('Trace').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /#log-1/);
assert.match(diagnoseText, /Request blocked/);
assert.match(diagnoseText, /This live log event does not include a policy decision\./);

// Dry-run /inspect text, optional JSON, and blocked state.
const inspectRequests = [];
context.fetch = async (requestPath, options = {}) => {
  const body = options.body ? JSON.parse(options.body) : undefined;
  inspectRequests.push({path: requestPath, method: options.method, body});
  return {ok: true, status: 200, json: async () => ({
    masked: typeof body.text === 'string' ? 'Email [MASKED:email]' : {messages: [{role: 'user', content: 'Email [MASKED:email]'}]},
    detections: {email: 1}, actions: {masked: 1, redacted: 0}, blocked: false
  })};
};
render(diagnoseIndex, {});
let inputArea = findNode(panel, node => node.tag === 'textarea');
assert.ok(inputArea, 'dry-run textarea');
inputArea.value = 'Email alice@example.com';
await findButton('Trace dry run').onclick();
diagnoseText = renderedText(panel);
assert.equal(inspectRequests.at(-1).path, '/inspect');
assert.equal(inspectRequests.at(-1).method, 'POST');
assert.deepEqual(inspectRequests.at(-1).body, {text: 'Email alice@example.com'});
assert.match(diagnoseText, /Dry run — nothing was sent upstream\./);
assert.match(diagnoseText, /Original → masked/);
assert.match(diagnoseText, /alice@example\.com/);
assert.match(diagnoseText, /Email \[MASKED:email\]/);
assert.match(diagnoseText, /Detection → masking trace/);
assert.match(diagnoseText, /detections\s+email: 1/);
assert.match(diagnoseText, /Actions: masked: 1, redacted: 0/);
for (const value of stored.values()) assert.ok(!String(value).includes('alice@example.com'), 'raw prompt not in storage');

inputArea = findNode(panel, node => node.tag === 'textarea');
inputArea.value = '{"model":"gpt-4o","messages":[{"role":"user","content":"Email alice@example.com"}]}';
await findButton('Trace dry run').onclick();
assert.deepEqual(inspectRequests.at(-1).body, {model: 'gpt-4o', messages: [{role: 'user', content: 'Email alice@example.com'}]});

context.fetch = async (requestPath, options = {}) => ({
  ok: true, status: 200, json: async () => ({blocked: true, masked: null, detections: {}, actions: {masked: 0, redacted: 0}})
});
inputArea = findNode(panel, node => node.tag === 'textarea');
inputArea.value = 'Synthetic blocked prompt sk-proj-TestValue1234567890';
await findButton('Trace dry run').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /Blocked by policy — dry run stopped; nothing would be sent upstream\./);
assert.match(diagnoseText, /Blocked by policy — dry run stopped/);
assert.match(diagnoseText, /Original \(not stored\)/);
assert.match(diagnoseText, /not reported \(blocked\)/);
assert.match(diagnoseText, /Restore not verified: the request was blocked by policy/);
assert.doesNotMatch(diagnoseText, /\b(?:undefined|null)\b/);

// /inspect restore, detector and trace metadata: verified, irreversible redactions, mismatch, and old-response compatibility.
inputArea = findNode(panel, node => node.tag === 'textarea');
inputArea.value = 'Email alice@example.com';
context.fetch = async () => ({ok: true, status: 200, json: async () => ({
  masked: 'Email [MASKED:email]', detections: {email: 1}, actions: {masked: 1, redacted: 0}, blocked: false,
  restore: {supported: true, masked_tokens: 1, redacted_values: 0, irreversible_redactions: false, reversible_verified: true, verified: true},
  detector: {enabled: true, active_rules: 4, neural_engine: false},
  trace: {dry_run: true, mode: 'enforce', stages: {mask_ms: 1.5, restore_ms: 0.2}, duration_ms: 2.1,
    cache: true, detector: {enabled: true}, actions: {masked: 1}}
})});
await findButton('Trace dry run').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /Restore verified: reversible masked tokens were restored/);
assert.match(diagnoseText, /detector\s+enabled: yes, active_rules: 4, neural_engine: no/);
assert.match(diagnoseText, /dry_run\s+yes/);
assert.match(diagnoseText, /trace_mode\s+enforce/);
assert.match(diagnoseText, /trace_stages\s+mask_ms: 1\.5, restore_ms: 0\.2/);
assert.match(diagnoseText, /duration_ms\s+2\.1/);
assert.match(diagnoseText, /mask_ms\s+1\.5/);
assert.match(diagnoseText, /restore_ms\s+0\.2/);
assert.match(diagnoseText, /trace_cache\s+yes/);
assert.match(diagnoseText, /trace_actions\s+masked: 1/);

// Real nested cache metadata from POST /inspect renders as readable stage values.
context.fetch = async () => ({ok: true, status: 200, json: async () => ({
  masked: 'Email [MASKED:email]', detections: {email: 1}, actions: {masked: 1, redacted: 0}, blocked: false,
  trace: {dry_run: true, mode: 'enforce', stages: {mask_ms: 0.4, restore_ms: 0.1}, duration_ms: 0.5,
    cache: {hits: 2, misses: 1, waits: 0}, detector: {enabled: true, active_rules: 3, neural_engine: true}}
})});
await findButton('Trace dry run').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /trace_cache\s+hits: 2, misses: 1, waits: 0/);
assert.match(diagnoseText, /detector\s+enabled: yes, active_rules: 3, neural_engine: yes/);
assert.doesNotMatch(diagnoseText, /\b(?:NaN|undefined|null)\b/);

context.fetch = async () => ({ok: true, status: 200, json: async () => ({
  masked: 'Email [MASKED:email] [REDACTED]', detections: {email: 1}, actions: {masked: 1, redacted: 1}, blocked: false,
  restore: {supported: true, masked_tokens: 1, redacted_values: 1, irreversible_redactions: true,
    reversible_verified: true, verified: false, reason: 'irreversible_redactions'},
  detector: {enabled: false},
  trace: {dry_run: true, mode: 'shadow', stages: {mask_ms: 1.1, restore_ms: 0}, duration_ms: 1.1, cache: false}
})});
await findButton('Trace dry run').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /Reversible masked tokens were restored and verified, but irreversible redactions remain \[REDACTED\] and cannot be restored; overall restore is not fully verified\./);
assert.doesNotMatch(diagnoseText, /irreversible redactions (?:were )?restored/i);
assert.match(diagnoseText, /irreversible_redactions\s+yes/);
assert.match(diagnoseText, /verified\s+no/);
assert.match(diagnoseText, /reason\s+irreversible_redactions/);
assert.match(diagnoseText, /detector\s+enabled: no/);

context.fetch = async () => ({ok: true, status: 200, json: async () => ({
  masked: 'Email [MASKED:email]', detections: {email: 1}, actions: {masked: 1, redacted: 0}, blocked: false,
  restore: {supported: true, masked_tokens: 1, redacted_values: 0, irreversible_redactions: false,
    reversible_verified: false, verified: false, reason: 'restore_mismatch'}
})});
await findButton('Trace dry run').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /Restore mismatch: reversible tokens were not verified as restored/);
assert.match(diagnoseText, /reason\s+restore_mismatch/);

// Old /inspect payload without restore/detector/trace stays honest and backwards compatible.
context.fetch = async () => ({ok: true, status: 200, json: async () => ({
  masked: 'Email [MASKED:email]', detections: {email: 1}, actions: {masked: 1, redacted: 0}, blocked: false
})});
await findButton('Trace dry run').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /Restore verification: not reported by the server\./);
assert.match(diagnoseText, /detector\s+not reported/);
assert.match(diagnoseText, /duration_ms\s+not reported/);
assert.doesNotMatch(diagnoseText, /\b(?:NaN|undefined|null)\b/);

// Doctor mocked responses: sequential calls, summary, expandable trace, failure and unauthorized handling.
await findButton('Self-test').onclick();
const doctorBodies = [];
context.fetch = async (requestPath, options = {}) => {
  if (requestPath === '/doctor') return {ok: false, status: 404, json: async () => ({})};
  const body = options.body ? JSON.parse(options.body) : {};
  doctorBodies.push({path: requestPath, body});
  const serialized = JSON.stringify(body).toLowerCase();
  const detections = {};
  if (serialized.includes('example.com')) detections.email = 1;
  if (serialized.includes('+48 512 345 678')) detections.phone = 1;
  if (serialized.includes('192.0.2.10')) detections.ipv4 = 1;
  if (serialized.includes('4111 1111 1111 1111')) detections.payment_card = 1;
  if (serialized.includes('pl61 1090')) detections.iban = 1;
  if (serialized.includes('44051401359')) detections.pesel = 1;
  if (serialized.includes('sk-proj-')) detections.openai = 1;
  return {ok: true, status: 200, json: async () => ({
    masked: typeof body.text === 'string' ? '[REDACTED]' : {messages: [{role: 'user', content: '[REDACTED]'}]},
    detections, actions: {masked: 1, redacted: 0}, blocked: false
  })};
};
await findButton('Run Doctor').onclick();
diagnoseText = renderedText(panel);
assert.equal(doctorBodies.length, 8);
assert.ok(doctorBodies.every(request => request.path === '/inspect'));
assert.match(diagnoseText, /8 passed \/ 0 failed \/ 8 total/);
assert.match(diagnoseText, /Server POST \/doctor is unavailable \(HTTP 404\); showing the labeled local fallback suite through POST \/inspect\./);
for (const label of ['Email address', 'Phone number', 'IPv4 address', 'Payment card (Luhn)', 'IBAN', 'PESEL (Polish PII)', 'API key / secret', 'JSON / protocol shape']) {
  assert.ok(diagnoseText.includes(label), label);
}
const doctorCase = findNode(panel, node => node.tag === 'details' && String(node.className).includes('doctor-case'));
assert.ok(doctorCase, 'expandable Doctor case');
assert.match(renderedText(doctorCase), /Detection → masking trace/);
assert.match(renderedText(doctorCase), /Synthetic input \(safe test value\)/);
assert.match(renderedText(panel), /Doctor covers dry-run policy and masking only/);

// Failure case: leaked synthetic email is reported as failed.
context.fetch = async (requestPath, options = {}) => {
  if (requestPath === '/doctor') return {ok: false, status: 405, json: async () => ({})};
  const body = options.body ? JSON.parse(options.body) : {};
  if (body.text && body.text.includes('alice.Example@example.com')) {
    return {ok: true, status: 200, json: async () => ({masked: body.text, detections: {}, actions: {masked: 0, redacted: 0}, blocked: false})};
  }
  return {ok: true, status: 200, json: async () => ({masked: '[REDACTED]', detections: {email: 1, phone: 1, ipv4: 1, payment_card: 1, iban: 1, pesel: 1, openai: 1}, actions: {masked: 1, redacted: 0}, blocked: false})};
};
await findButton('Run Doctor').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /7 passed \/ 1 failed \/ 8 total/);
assert.match(diagnoseText, /Sensitive synthetic value still appears in masked output/);

// Unauthorized/error handling for Doctor: primary 401 shows an error and does not fall back.
context.fetch = async () => ({ok: false, status: 401, json: async () => ({})});
await findButton('Run Doctor').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /Doctor error: Invalid management key/);
assert.equal(diagnoseState().doctorResults.length, 0);
assert.equal(diagnoseState().doctorSource, '');
assert.doesNotMatch(diagnoseText, /passed/);

// Additional rigor: Doctor assertions must fail truthfully for missing actions or detections.
function expectedDoctorDetectionsFor(body) {
  const serialized = JSON.stringify(body).toLowerCase();
  const detections = {};
  if (serialized.includes('example.com')) detections.email = 1;
  if (serialized.includes('+48 512 345 678')) detections.phone = 1;
  if (serialized.includes('192.0.2.10')) detections.ipv4 = 1;
  if (serialized.includes('4111 1111 1111 1111')) detections.payment_card = 1;
  if (serialized.includes('pl61 1090')) detections.iban = 1;
  if (serialized.includes('44051401359')) detections.pesel = 1;
  if (serialized.includes('sk-proj-')) detections.openai = 1;
  return detections;
}
function resetDiagnoseForTest() {
  disconnect('Logged out');
}
async function ensureTraceMode() {
  if (!findButton('Request trace')) return;
  const savedFetch = context.fetch;
  context.fetch = async requestPath => (requestPath.startsWith('/audit') || requestPath.startsWith('/traces'))
    ? {ok: true, status: 200, json: async () => ({events: []})}
    : savedFetch(requestPath);
  await findButton('Request trace').onclick();
  context.fetch = savedFetch;
}
resetDiagnoseForTest();
render(diagnoseIndex, {});
context.fetch = async (requestPath, options = {}) => {
  if (requestPath === '/doctor') return {ok: false, status: 404, json: async () => ({})};
  const body = options.body ? JSON.parse(options.body) : {};
  return {ok: true, status: 200, json: async () => ({
    masked: '[REDACTED]', detections: expectedDoctorDetectionsFor(body), actions: {masked: 0, redacted: 0}, blocked: false
  })};
};
await findButton('Run Doctor').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /0 passed \/ 8 failed \/ 8 total/);
assert.match(diagnoseText, /no masking or redaction action was reported/);

resetDiagnoseForTest();
render(diagnoseIndex, {});
context.fetch = async requestPath => requestPath === '/doctor'
  ? {ok: false, status: 404, json: async () => ({})}
  : {ok: true, status: 200, json: async () => ({
    masked: '[REDACTED]', detections: {}, actions: {masked: 1, redacted: 0}, blocked: false
  })};
await findButton('Run Doctor').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /0 passed \/ 8 failed \/ 8 total/);
assert.match(diagnoseText, /Expected detection not reported/);

resetDiagnoseForTest();
render(diagnoseIndex, {});
context.fetch = async requestPath => requestPath === '/doctor'
  ? {ok: false, status: 404, json: async () => ({})}
  : {ok: true, status: 200, json: async () => ({
    masked: null, detections: {}, actions: {masked: 0, redacted: 0}, blocked: true
  })};
await findButton('Run Doctor').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /8 passed \/ 0 failed \/ 8 total/);
assert.match(diagnoseText, /Blocked by policy; no original sensitive value/);

resetDiagnoseForTest();
render(diagnoseIndex, {});
context.fetch = async (requestPath, options = {}) => {
  if (requestPath === '/doctor') return {ok: false, status: 404, json: async () => ({})};
  const body = options.body ? JSON.parse(options.body) : {};
  return {ok: true, status: 200, json: async () => ({
    masked: body.text || JSON.stringify(body), detections: expectedDoctorDetectionsFor(body), actions: {masked: 1, redacted: 0}, blocked: true
  })};
};
await findButton('Run Doctor').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /0 passed \/ 8 failed \/ 8 total/);
assert.match(diagnoseText, /Sensitive synthetic value still appears in masked output/);

resetDiagnoseForTest();
render(diagnoseIndex, {});
context.fetch = async requestPath => requestPath === '/doctor'
  ? {ok: false, status: 404, json: async () => ({})}
  : {ok: true, status: 200, json: async () => ({nonsense: true})};
await findButton('Run Doctor').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /0 passed \/ 8 failed \/ 8 total/);
assert.match(diagnoseText, /Malformed \/inspect response\./);

// /doctor primary: per-case pass/fail/skip, summary, aggregate trace, scope and privacy note.
resetDiagnoseForTest();
render(diagnoseIndex, {});
const primaryDoctorCalls = [];
context.fetch = async (requestPath, options = {}) => {
  primaryDoctorCalls.push({path: requestPath, method: options.method, body: options.body ? JSON.parse(options.body) : undefined});
  return {ok: true, status: 200, json: async () => sampleDoctorResponse()};
};
await findButton('Run Doctor').onclick();
assert.deepEqual(primaryDoctorCalls, [{path: '/doctor', method: 'POST', body: {}}]);
diagnoseText = renderedText(panel);
assert.equal(diagnoseState().doctorSource, 'doctor');
assert.match(diagnoseText, /Source: POST \/doctor/);
assert.match(diagnoseText, /1 passed \/ 1 failed \/ 1 skipped \/ 3 total · ok: no/);
assert.match(diagnoseText, /Doctor scope: Synthetic dry-run masking checks only: does not test upstream forwarding, SSE\/WebSocket, retries, or cache\./);
assert.match(diagnoseText, /Doctor uses synthetic values only, sends nothing upstream, and stores no prompt text/);
assert.match(diagnoseText, /Doctor aggregate trace/);
assert.match(diagnoseText, /dry_run\s+yes/);
assert.match(diagnoseText, /prepare_ms: 2, restore_ms: 0\.4/);
assert.match(diagnoseText, /detector\s+enabled: yes, active_rules: 5, neural_engine: no/);
assert.match(diagnoseText, /total: 3, passed: 1, failed: 1, skipped: 1/);
const doctorCases = [];
const collectCases = node => {
  if (!node) return;
  if (node.tag === 'details' && String(node.className).includes('doctor-case')) doctorCases.push(node);
  for (const child of node.children || []) collectCases(child);
};
collectCases(panel);
assert.equal(doctorCases.length, 3);
assert.match(String(doctorCases[0].className), /doctor-pass/);
assert.equal(doctorCases[0].open, false);
assert.match(renderedText(doctorCases[0]), /Detection → masking trace/);
assert.match(renderedText(doctorCases[0]), /Restore verified: reversible masked tokens were restored/);
assert.match(renderedText(doctorCases[0]), /dry_run\s+yes/);
assert.match(renderedText(doctorCases[0]), /mask_ms\s+1/);
assert.match(String(doctorCases[1].className), /doctor-fail/);
assert.equal(doctorCases[1].open, true);
assert.match(renderedText(doctorCases[1]), /Expected detection not reported/);
assert.match(String(doctorCases[2].className), /doctor-skip/);
assert.equal(doctorCases[2].open, true);
assert.match(renderedText(doctorCases[2]), /No custom policy configured/);
assert.doesNotMatch(diagnoseText, /\b(?:NaN|undefined|null)\b/);
assert.equal(findNode(panel, node => node.innerHTML !== undefined), null, 'Doctor renders via textContent only');
assert.equal(findNode(panel, node => ['img', 'script', 'svg', 'a'].includes(node.tag)), null, 'no injected Doctor elements');

// /doctor malformed response is an error and does not silently fall back to /inspect.
resetDiagnoseForTest();
render(diagnoseIndex, {});
const malformedDoctorPaths = [];
context.fetch = async requestPath => {
  malformedDoctorPaths.push(requestPath);
  return {ok: true, status: 200, json: async () => ({results: 'not-an-array'})};
};
await findButton('Run Doctor').onclick();
diagnoseText = renderedText(panel);
assert.deepEqual(malformedDoctorPaths, ['/doctor']);
assert.match(diagnoseText, /Doctor error: Malformed \/doctor response: results list missing\./);
assert.equal(diagnoseState().doctorResults.length, 0);
assert.equal(diagnoseState().doctorSource, '');

// Malformed Doctor summary/status fields use conservative fallbacks; null item.restore falls back to data.restore.
resetDiagnoseForTest();
render(diagnoseIndex, {});
context.fetch = async () => ({ok: true, status: 200, json: async () => ({
  results: [
    {id: 'missing-status', name: 'Missing status', display: 'synthetic', pass: 'false'},
    {id: 'restore-fallback', name: 'Restore fallback', display: 'synthetic', pass: true, status: 'pass',
      data: {masked: '[REDACTED]', detections: {email: 1}, actions: {masked: 1, redacted: 0}, blocked: false,
        restore: {supported: true, enabled: true, verified: true, reversible_verified: true, masked_tokens: 1,
          redacted_values: 0, irreversible_redactions: false}},
      restore: null}
  ],
  summary: {total: null, passed: null, failed: null, skipped: null, ok: 'false'}
})});
await findButton('Run Doctor').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /1 passed \/ 1 failed \/ 0 skipped \/ 2 total · ok: no/);
assert.match(diagnoseText, /Restore verified: reversible masked tokens were restored/);
assert.doesNotMatch(diagnoseText, /\b(?:NaN|undefined|null)\b/);

// /doctor network error is reported honestly.
resetDiagnoseForTest();
render(diagnoseIndex, {});
context.fetch = async () => {throw new Error('doctor offline');};
await findButton('Run Doctor').onclick();
assert.match(renderedText(panel), /Doctor error: doctor offline/);
assert.equal(diagnoseState().doctorRunning, false);

// /doctor 404 + /inspect 404 is honestly reported as unsupported.
resetDiagnoseForTest();
render(diagnoseIndex, {});
const unsupportedPaths = [];
context.fetch = async requestPath => {
  unsupportedPaths.push(requestPath);
  return {ok: false, status: 404, json: async () => ({})};
};
await findButton('Run Doctor').onclick();
diagnoseText = renderedText(panel);
assert.deepEqual(unsupportedPaths, ['/doctor', '/inspect']);
assert.equal(diagnoseState().doctorUnsupported, true);
assert.equal(diagnoseState().doctorSource, 'fallback');
assert.match(diagnoseText, /Doctor is unsupported: POST \/doctor and POST \/inspect are unavailable \(HTTP 404\/405\)\./);
assert.equal(diagnoseState().doctorResults.length, 0);

// Dry-run: malformed payload, network failure, invalid JSON input, escaping, raciness, and stale logout.
resetDiagnoseForTest();
render(diagnoseIndex, {});
await ensureTraceMode();
inputArea = findNode(panel, node => node.tag === 'textarea');
inputArea.value = 'Email alice@example.com';
context.fetch = async () => ({ok: true, status: 200, json: async () => null});
await findButton('Trace dry run').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /Dry-run error: Malformed \/inspect response\./);

context.fetch = async () => {throw new Error('network down');};
await findButton('Trace dry run').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /Dry-run error: network down/);

const dryRunRequests = [];
context.fetch = async (requestPath, options = {}) => {
  dryRunRequests.push({path: requestPath, method: options.method, body: options.body ? JSON.parse(options.body) : undefined});
  return {ok: true, status: 200, json: async () => ({
    masked: 'masked {bad json', detections: {email: 1}, actions: {masked: 1, redacted: 0}, blocked: false
  })};
};
inputArea.value = '{bad json';
await findButton('Trace dry run').onclick();
assert.deepEqual(dryRunRequests.at(-1).body, {text: '{bad json'});
assert.match(renderedText(panel), /\{bad json/);

const xssOriginal = '<img src=x onerror=alert(1)>';
const xssMasked = '<script>alert(1)</script><img src=x onerror=alert(1)>';
inputArea.value = xssOriginal;
context.fetch = async () => ({ok: true, status: 200, json: async () => ({
  masked: xssMasked, detections: {email: 1}, actions: {masked: 1, redacted: 0}, blocked: false
})});
await findButton('Trace dry run').onclick();
diagnoseText = renderedText(panel);
assert.ok(diagnoseText.includes(xssOriginal), 'original payload rendered literally');
assert.ok(diagnoseText.includes(xssMasked), 'masked payload rendered literally');
assert.equal(findNode(panel, node => node.innerHTML !== undefined), null, 'dry-run renders via textContent only');
assert.equal(findNode(panel, node => ['img', 'script', 'a'].includes(node.tag)), null, 'no injected elements');

resetDiagnoseForTest();
render(diagnoseIndex, {});
await ensureTraceMode();
inputArea = findNode(panel, node => node.tag === 'textarea');
const pendingDryRuns = [];
context.fetch = (requestPath, options = {}) => new Promise(resolve => {
  pendingDryRuns.push({body: options.body ? JSON.parse(options.body) : undefined, resolve});
});
inputArea.value = 'first prompt sk-first';
const firstDryClick = findButton('Trace dry run').onclick();
assert.equal(pendingDryRuns.length, 1);
inputArea.value = 'second prompt sk-second';
const secondDryClick = findButton('Trace dry run').onclick();
assert.equal(pendingDryRuns.length, 2);
pendingDryRuns[1].resolve({ok: true, status: 200, json: async () => ({
  masked: 'second masked output', detections: {email: 1}, actions: {masked: 1, redacted: 0}, blocked: false
})});
await secondDryClick;
assert.match(renderedText(panel), /second masked output/);
pendingDryRuns[0].resolve({ok: true, status: 200, json: async () => ({
  masked: 'first masked output', detections: {email: 1}, actions: {masked: 1, redacted: 0}, blocked: false
})});
await firstDryClick;
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /second masked output/);
assert.doesNotMatch(diagnoseText, /first masked output/);
assert.equal(diagnoseState().dryRun.raw, 'second prompt sk-second');

resetDiagnoseForTest();
render(diagnoseIndex, {});
render(diagnoseIndex, {});
await ensureTraceMode();
inputArea = findNode(panel, node => node.tag === 'textarea');
inputArea.value = 'pending secret bob@example.com';
let resolvePendingDry;
context.fetch = () => new Promise(resolve => {resolvePendingDry = resolve;});
const pendingDryClick = findButton('Trace dry run').onclick();
assert.ok(resolvePendingDry);
resetDiagnoseForTest();
resolvePendingDry({ok: true, status: 200, json: async () => ({
  masked: '[REDACTED]', detections: {email: 1}, actions: {masked: 1, redacted: 0}, blocked: false
})});
await pendingDryClick;
assert.equal(diagnoseState().dryRun, null);
assert.equal(diagnoseState().draft, '');
assert.equal(panel.children.length, 0);

// Logout clears Diagnose prompt, results, trace, and Doctor state.
function sampleDoctorResponse(){
  return {
    results: [
      {id: 'email', name: 'Email address', display: 'alice@example.com',
        data: {masked: '[MASKED:email]', detections: {email: 1}, actions: {masked: 1, redacted: 0}, blocked: false},
        pass: true, status: 'pass',
        restore: {supported: true, masked_tokens: 1, redacted_values: 0, irreversible_redactions: false, reversible_verified: true, verified: true},
        trace: {dry_run: true, mode: 'enforce', stages: {mask_ms: 1, restore_ms: 0.4}, duration_ms: 1.4, cache: true}},
      {id: 'custom_policy', name: 'Custom policy', display: 'safe@example.com',
        data: {masked: 'safe@example.com', detections: {}, actions: {masked: 0, redacted: 0}, blocked: false},
        pass: false, status: 'fail', reason: 'Expected detection not reported'},
      {id: 'custom_policy_2', name: 'Custom policy (optional)', display: 'synthetic',
        pass: false, status: 'skip', reason: 'No custom policy configured'}
    ],
    summary: {total: 3, passed: 1, failed: 1, skipped: 1, ok: false},
    scope: 'Synthetic dry-run masking checks only: does not test upstream forwarding, SSE/WebSocket, retries, or cache.',
    trace: {dry_run: true, mode: 'enforce', stages: {prepare_ms: 2, restore_ms: 0.4},
      detector: {enabled: true, active_rules: 5, neural_engine: false},
      doctor: {total: 3, passed: 1, failed: 1, skipped: 1}}
  };
}
resetDiagnoseForTest();
render(diagnoseIndex, {});
context.fetch = async (requestPath, options = {}) => {
  if (requestPath.startsWith('/traces') || requestPath.startsWith('/audit')) {
    return {ok: true, status: 200, json: async () => ({events: [
      {request_id: 'logout-trace', timestamp: 1700000000000, provider: 'internal', decision: 'blocked'}
    ]})};
  }
  if (requestPath === '/doctor') {
    return {ok: true, status: 200, json: async () => sampleDoctorResponse()};
  }
  const body = options.body ? JSON.parse(options.body) : {};
  return {ok: true, status: 200, json: async () => ({
    masked: '[REDACTED]', detections: expectedDoctorDetectionsFor(body), actions: {masked: 1, redacted: 0}, blocked: false
  })};
};
await findButton('Run Doctor').onclick();
assert.equal(diagnoseState().doctorResults.length, 3);
assert.equal(diagnoseState().doctorSource, 'doctor');
await findButton('Request trace').onclick();
assert.equal(diagnoseState().traceEvents.length, 1);
assert.equal(diagnoseState().traceSource, 'traces');
inputArea = findNode(panel, node => node.tag === 'textarea');
const logoutPrompt = 'Sensitive logout prompt alice@example.com';
inputArea.value = logoutPrompt;
await findButton('Trace dry run').onclick();
let populated = diagnoseState();
assert.equal(populated.draft, logoutPrompt);
assert.equal(populated.dryRun.raw, logoutPrompt);
assert.equal(populated.doctorResults.length, 3);
assert.equal(populated.doctorSource, 'doctor');
assert.ok(populated.doctorSummary);
assert.ok(populated.doctorScope);
assert.ok(populated.doctorTrace);
assert.equal(populated.traceEvents.length, 1);
assert.equal(populated.traceSource, 'traces');
resetDiagnoseForTest();
const cleared = diagnoseState();
assert.equal(cleared.mode, 'selftest');
assert.equal(cleared.draft, '');
assert.equal(cleared.dryRun, null);
assert.equal(cleared.doctorResults.length, 0);
assert.equal(cleared.doctorRunning, false);
assert.equal(cleared.doctorError, '');
assert.equal(cleared.doctorSource, '');
assert.equal(cleared.doctorSummary, null);
assert.equal(cleared.doctorScope, '');
assert.equal(cleared.doctorTrace, null);
assert.equal(cleared.doctorUnsupported, false);
assert.equal(cleared.doctorFallbackStatus, '');
assert.equal(cleared.traceEvents.length, 0);
assert.equal(cleared.traceEventsLoaded, false);
assert.equal(cleared.traceEventsLoading, false);
assert.equal(cleared.traceEventsError, '');
assert.equal(cleared.traceSource, '');
assert.equal(cleared.traceSelectedKey, '');
assert.equal(cleared.traceEventFallback, null);
assert.equal(panel.children.length, 0);
for (const value of stored.values()) assert.ok(!String(value).includes(logoutPrompt), 'raw prompt cleared from storage');

// Trace: malformed /traces, network failure, HTTP errors, selection, mode switch, fallback matching, stale replies, escaping.
resetDiagnoseForTest();
render(diagnoseIndex, {});
context.fetch = async () => ({ok: true, status: 200, json: async () => null});
await findButton('Request trace').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /Could not load recent trace events: Malformed \/traces response: events list missing\./);
assert.doesNotMatch(diagnoseText, /No recent trace events reported/);

context.fetch = async () => ({ok: true, status: 200, json: async () => ({events: []})});
await findButton('Refresh trace').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /No recent trace events reported\./);
assert.doesNotMatch(diagnoseText, /Could not load recent trace events/);

context.fetch = async () => {throw new Error('trace offline');};
await findButton('Refresh trace').onclick();
assert.match(renderedText(panel), /Could not load recent trace events: trace offline/);

context.fetch = async () => ({ok: false, status: 500, json: async () => ({error: {message: 'trace disabled'}})});
await findButton('Refresh trace').onclick();
assert.match(renderedText(panel), /Could not load recent trace events: trace disabled/);

context.fetch = async () => ({ok: false, status: 401, json: async () => ({})});
await findButton('Refresh trace').onclick();
assert.match(renderedText(panel), /Could not load recent trace events: Invalid management key/);
assert.equal(diagnoseState().traceEventsLoaded, false, 'failed trace load remains retryable');
context.fetch = async () => ({ok: true, status: 200, json: async () => ({events: []})});
await findButton('Self-test').onclick();
await findButton('Request trace').onclick();
assert.match(renderedText(panel), /No recent trace events reported\./);
assert.equal(diagnoseState().traceEventsLoaded, true);

resetDiagnoseForTest();
render(diagnoseIndex, {});
let auditCallCount = 0;
context.fetch = async () => {
  auditCallCount++;
  return {ok: true, status: 200, json: async () => ({events: [
    {request_id: 'req-a', timestamp: 1700000000000, provider: 'p-a', decision: 'allowed'},
    {request_id: 'req-b', timestamp: 1700000001000, provider: 'p-b', decision: 'masked'}
  ]})};
};
await findButton('Request trace').onclick();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /#req-a/);
assert.match(diagnoseText, /#req-b/);
let traceDetail = findNode(panel, node => String(node.className).includes('trace-detail'));
assert.match(renderedText(traceDetail), /request_id req-b/);
const traceSelect = findNode(panel, node => node.tag === 'select' && String(node.className).includes('trace-select'));
assert.ok(traceSelect, 'trace selector');
traceSelect.value = 'req:req-a';
traceSelect.onchange();
traceDetail = findNode(panel, node => String(node.className).includes('trace-detail'));
assert.match(renderedText(traceDetail), /request_id req-a/);
assert.match(renderedText(traceDetail), /p-a/);
const draftArea = findNode(panel, node => node.tag === 'textarea');
draftArea.value = 'draft stays in memory';
draftArea.oninput();
await findButton('Self-test').onclick();
await findButton('Request trace').onclick();
assert.equal(auditCallCount, 1, 'loaded trace list is reused after mode switch');
traceDetail = findNode(panel, node => String(node.className).includes('trace-detail'));
assert.match(renderedText(traceDetail), /request_id req-a/);
assert.equal(findNode(panel, node => node.tag === 'textarea').value, 'draft stays in memory');

// A conflicting id must not override a differing request_id in fallback matching.
resetDiagnoseForTest();
render(0, {events: [{id: 1, request_id: 'req-target', timestamp: 1700000000000, provider: 'target-provider', decision: 'blocked'}], pages: 1, total: 1});
await findButton('Trace').onclick();
context.fetch = async () => ({ok: true, status: 200, json: async () => ({events: [
  {id: 1, request_id: 'req-other', timestamp: 1700000000000, provider: 'wrong-provider', decision: 'allowed'}
]})});
await findButton('Refresh trace').onclick();
traceDetail = findNode(panel, node => String(node.className).includes('trace-detail'));
diagnoseText = renderedText(traceDetail);
assert.match(diagnoseText, /request_id req-target/);
assert.match(diagnoseText, /target-provider/);
assert.doesNotMatch(diagnoseText, /wrong-provider/);
assert.match(renderedText(panel), /from Audit \/ Live logs/);

// Matching request_id refreshes fallback details from the loaded audit list.
resetDiagnoseForTest();
render(0, {events: [{request_id: 'req-match', timestamp: 1700000000000, provider: 'audit-label', decision: 'masked'}], pages: 1, total: 1});
await findButton('Trace').onclick();
context.fetch = async () => ({ok: true, status: 200, json: async () => ({events: [
  {request_id: 'req-match', timestamp: 1700000000000, provider: 'audit-live', decision: 'masked'}
]})});
await findButton('Refresh trace').onclick();
traceDetail = findNode(panel, node => String(node.className).includes('trace-detail'));
assert.match(renderedText(traceDetail), /audit-live/);
assert.doesNotMatch(renderedText(panel), /from Audit \/ Live logs/);

// Pending trace load must not clobber a mode switch; switching back shows loaded data.
resetDiagnoseForTest();
render(diagnoseIndex, {});
let resolvePendingTrace;
context.fetch = () => new Promise(resolve => {resolvePendingTrace = resolve;});
const pendingTraceClick = findButton('Request trace').onclick();
assert.ok(resolvePendingTrace);
await findButton('Self-test').onclick();
assert.match(renderedText(panel), /Doctor — synthetic dry-run self-test/);
resolvePendingTrace({ok: true, status: 200, json: async () => ({events: [
  {request_id: 'late-req', timestamp: 1700000000000, provider: 'late', decision: 'blocked'}
]})});
await pendingTraceClick;
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /Doctor — synthetic dry-run self-test/);
assert.doesNotMatch(diagnoseText, /Recent requests/);
await findButton('Request trace').onclick();
assert.match(renderedText(panel), /#late-req/);

// Opening a trace while a trace load is already pending attaches to that load and renders once it completes.
resetDiagnoseForTest();
render(diagnoseIndex, {});
setKeyForTest('trace-load-key');
let resolveOpenTraceLoad;
context.fetch = () => new Promise(resolve => {resolveOpenTraceLoad = resolve;});
const openTraceLoad = loadTraceEvents();
assert.ok(resolveOpenTraceLoad);
openTraceEvent({request_id: 'pending-open', timestamp: 1700000000000, provider: 'pending', decision: 'blocked'});
assert.match(renderedText(panel), /Loading recent trace events/);
resolveOpenTraceLoad({ok: true, status: 200, json: async () => ({events: [
  {request_id: 'pending-open', timestamp: 1700000000000, provider: 'pending', decision: 'blocked'}
]})});
await openTraceLoad;
await Promise.resolve();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /request_id pending-open/);
assert.match(diagnoseText, /Blocked by policy: the request did not reach an upstream provider\./);
assert.doesNotMatch(diagnoseText, /Loading recent trace events/);

let resolveReloadTrace;
context.fetch = () => new Promise(resolve => {resolveReloadTrace = resolve;});
const reloadTrace = loadTraceEvents();
assert.ok(resolveReloadTrace);
openTraceEvent({request_id: 'pending-reload', timestamp: 1700000000000, provider: 'pending', decision: 'allowed'});
assert.match(renderedText(panel), /Loading recent trace events/);
resolveReloadTrace({ok: true, status: 200, json: async () => ({events: [
  {request_id: 'pending-reload', timestamp: 1700000000000, provider: 'pending', decision: 'allowed'}
]})});
await reloadTrace;
await Promise.resolve();
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /request_id pending-reload/);
assert.doesNotMatch(diagnoseText, /Loading recent trace events/);

// Pending trace load after logout must not repopulate cleared state.
resetDiagnoseForTest();
render(diagnoseIndex, {});
let resolveGhostTrace;
context.fetch = () => new Promise(resolve => {resolveGhostTrace = resolve;});
const ghostTraceClick = findButton('Request trace').onclick();
assert.ok(resolveGhostTrace);
resetDiagnoseForTest();
resolveGhostTrace({ok: true, status: 200, json: async () => ({events: [
  {request_id: 'ghost-req', timestamp: 1700000000000, provider: 'ghost', decision: 'blocked'}
]})});
await ghostTraceClick;
const ghostState = diagnoseState();
assert.equal(ghostState.mode, 'selftest');
assert.equal(ghostState.traceEvents.length, 0);
assert.equal(ghostState.traceEventsLoaded, false);
assert.equal(ghostState.traceEventsError, '');
assert.equal(ghostState.traceSelectedKey, '');
assert.equal(panel.children.length, 0);

// Trace metadata escapes hostile strings.
resetDiagnoseForTest();
render(diagnoseIndex, {});
const hostileRequest = '<img src=x onerror=alert(1)>';
const hostileProvider = '<script>alert(1)</script>';
const hostileMessage = '<svg onload=alert(1)>';
context.fetch = async () => ({ok: true, status: 200, json: async () => ({events: [
  {request_id: hostileRequest, timestamp: 1700000000000, provider: hostileProvider, decision: '<b>blocked</b>', message: hostileMessage}
]})});
await findButton('Request trace').onclick();
diagnoseText = renderedText(panel);
for (const literal of [hostileRequest, hostileProvider, hostileMessage]) assert.ok(diagnoseText.includes(literal), 'trace literal payload');
assert.equal(findNode(panel, node => node.innerHTML !== undefined), null, 'trace renders via textContent only');
assert.equal(findNode(panel, node => ['img', 'script', 'svg', 'a'].includes(node.tag)), null, 'no injected trace elements');

// Doctor: repeated clicks are ignored while running; switching away is not clobbered; logout yields no stale results.
resetDiagnoseForTest();
render(diagnoseIndex, {});
let doctorCalls = 0, releaseFirstDoctor;
context.fetch = requestPath => {
  doctorCalls++;
  assert.equal(requestPath, '/doctor');
  const response = {ok: true, status: 200, json: async () => sampleDoctorResponse()};
  if (doctorCalls === 1) return new Promise(resolve => {releaseFirstDoctor = () => resolve(response);});
  return Promise.resolve(response);
};
const firstRun = findButton('Run Doctor').onclick();
assert.equal(doctorCalls, 1);
const disabledDoctorButton = findButton('Run Doctor');
assert.equal(disabledDoctorButton.disabled, true);
await disabledDoctorButton.onclick();
assert.equal(doctorCalls, 1);
assert.ok(releaseFirstDoctor);
releaseFirstDoctor();
await firstRun;
assert.equal(doctorCalls, 1);
diagnoseText = renderedText(panel);
assert.match(diagnoseText, /1 passed \/ 1 failed \/ 1 skipped \/ 3 total · ok: no/);
assert.equal(diagnoseState().doctorResults.length, 3);
assert.equal(diagnoseState().doctorRunning, false);

resetDiagnoseForTest();
render(diagnoseIndex, {});
let switchDoctorCalls = 0, releaseSwitchDoctor;
context.fetch = requestPath => {
  switchDoctorCalls++;
  assert.equal(requestPath, '/doctor');
  const response = {ok: true, status: 200, json: async () => sampleDoctorResponse()};
  if (switchDoctorCalls === 1) return new Promise(resolve => {releaseSwitchDoctor = () => resolve(response);});
  return Promise.resolve(response);
};
const switchedDoctorRun = findButton('Run Doctor').onclick();
render(0, {events: [{request_id: 'audit-during-doctor', timestamp: 1700000000000, provider: 'internal', decision: 'allowed'}], pages: 1, total: 1});
assert.match(renderedText(panel), /audit-during-doctor/);
releaseSwitchDoctor();
await switchedDoctorRun;
diagnoseText = renderedText(panel);
assert.doesNotMatch(diagnoseText, /Doctor — synthetic dry-run self-test/);
assert.match(diagnoseText, /audit-during-doctor/);
assert.equal(diagnoseState().doctorResults.length, 3);
assert.equal(diagnoseState().doctorSource, 'doctor');
assert.equal(diagnoseState().doctorRunning, false);

resetDiagnoseForTest();
render(diagnoseIndex, {});
let logoutDoctorCalls = 0, releaseLogoutDoctor;
context.fetch = requestPath => {
  logoutDoctorCalls++;
  assert.equal(requestPath, '/doctor');
  return new Promise(resolve => {
    releaseLogoutDoctor = () => resolve({ok: true, status: 200, json: async () => sampleDoctorResponse()});
  });
};
const logoutDoctorRun = findButton('Run Doctor').onclick();
resetDiagnoseForTest();
releaseLogoutDoctor();
await logoutDoctorRun;
assert.equal(logoutDoctorCalls, 1, 'stale Doctor run stops after logout');
const clearedDoctor = diagnoseState();
assert.equal(clearedDoctor.doctorResults.length, 0);
assert.equal(clearedDoctor.doctorRunning, false);
assert.equal(clearedDoctor.doctorSource, '');
assert.equal(clearedDoctor.doctorSummary, null);
assert.equal(clearedDoctor.doctorScope, '');
assert.equal(clearedDoctor.doctorTrace, null);
assert.equal(clearedDoctor.doctorError, '');
assert.equal(panel.children.length, 0);

// Pending /doctor 404 fallback loop must stop after logout without repopulating state.
resetDiagnoseForTest();
render(diagnoseIndex, {});
let fallbackLogoutCalls = 0, releaseFallbackDoctor;
context.fetch = (requestPath, options = {}) => {
  fallbackLogoutCalls++;
  if (requestPath === '/doctor') return Promise.resolve({ok: false, status: 404, json: async () => ({})});
  return new Promise(resolve => {
    releaseFallbackDoctor = () => resolve({ok: true, status: 200, json: async () => {
      const body = options.body ? JSON.parse(options.body) : {};
      return {masked: '[REDACTED]', detections: expectedDoctorDetectionsFor(body), actions: {masked: 1, redacted: 0}, blocked: false};
    }});
  });
};
const fallbackLogoutRun = findButton('Run Doctor').onclick();
for (let i = 0; i < 10 && !releaseFallbackDoctor; i++) await Promise.resolve();
assert.ok(releaseFallbackDoctor, 'fallback /inspect request pending');
resetDiagnoseForTest();
releaseFallbackDoctor();
await fallbackLogoutRun;
assert.equal(fallbackLogoutCalls, 2, 'first /inspect fallback stopped after logout');
const clearedFallbackDoctor = diagnoseState();
assert.equal(clearedFallbackDoctor.doctorResults.length, 0);
assert.equal(clearedFallbackDoctor.doctorRunning, false);
assert.equal(clearedFallbackDoctor.doctorSource, '');
assert.equal(panel.children.length, 0);