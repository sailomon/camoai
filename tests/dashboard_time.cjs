// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const source = fs.readFileSync(`${__dirname}/../src/ops/dashboard/dashboard.js`, 'utf8');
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
const {eventDate,normalizePageInput,render,renderCategories,categorySort} = vm.runInNewContext(
  source + '\n({eventDate,normalizePageInput,categorySort,renderCategories,render:(index,data)=>{tab=index;page=0;for(const k in filterState)delete filterState[k];show(data,0)}})',
  {document, window: {}}
);
function tableParts() {
  const table = panel.children.find(child => child.tag === 'table');
  return {table, head: table.children.find(child => child.tag === 'thead'), body: table.children.find(child => child.tag === 'tbody')};
}
for (const [tab,data,label] of [
  [4,{findings:[{first_seen:1700000000,provider:'internal',category:'email'}],pages:1,total:1},'email'],
  [0,{events:[{timestamp:1700000000000,provider:'internal',decision:'masked'}],pages:1,total:1},'masked']
]) {
  render(tab,data);
  const {head,body} = tableParts();
  assert.ok(head.children[0].children.length >= 4);
  const cells = body.children[0].children;
  assert.equal(cells[0].textContent,new Date(1700000000000).toLocaleTimeString());
  assert.equal(cells[1].textContent,label);
  assert.equal(cells[2].textContent,'internal');
  if (tab === 4) {
    assert.equal(cells[4].children[0].textContent,'Dismiss false positive');
    assert.equal(head.children[0].children[1].children.length,2);
    const filterList = head.children[0].children[1].children[1].children[1];
    assert.equal(filterList.children.length,1);
    assert.equal(filterList.children[0].textContent,'No values');
  }
}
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
assert.deepEqual(detRows(), [['phone', '5'], ['email', '2'], ['iban', '1']]);
const detHeaders = () => detTable().children[0].children[0].children;
assert.equal(detHeaders()[0].children[0].textContent, 'Name');
assert.equal(detHeaders()[1].children[0].textContent, 'Value ▼');
detHeaders()[1].children[0].onclick();
assert.deepEqual(detRows(), [['iban', '1'], ['email', '2'], ['phone', '5']]);
assert.equal(detHeaders()[1].children[0].textContent, 'Value ▲');
detHeaders()[0].children[0].onclick();
assert.deepEqual(detRows(), [['email', '2'], ['iban', '1'], ['phone', '5']]);
assert.equal(detHeaders()[0].children[0].textContent, 'Name ▲');
assert.equal(categorySort.key, 'name');
assert.equal(categorySort.dir, 'asc');
