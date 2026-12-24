// SPDX-FileCopyrightText: 2026 sailomon
// SPDX-License-Identifier: Apache-2.0

const assert = require('node:assert/strict');
const fs = require('node:fs');
const vm = require('node:vm');
const header = fs.readFileSync(`${__dirname}/../src/ops/dashboard.hpp`, 'utf8');
const source = header.split('<script>')[1].split('</script>')[0];
function element(tag) {
  return {tag, children: [], append(child) {this.children.push(child)}, replaceChildren() {this.children = []}};
}
const panel = element('section');
const document = {
  createElement: element,
  querySelector: name => name === 'section' ? panel : element(name),
  querySelectorAll: () => []
};
const {eventDate,render} = vm.runInNewContext(source + '\n({eventDate,render:(index,data)=>{tab=index;show(data,0)}})', {document, window: {}});
for (const [tab,data,label] of [
  [3,{findings:[{first_seen:1700000000,provider:'internal',category:'email'}]},'email'],
  [0,{events:[{timestamp:1700000000000,provider:'internal',decision:'masked'}]},'masked']
]) {
  render(tab,data);
  const table = panel.children.find(child => child.tag === 'table');
  assert.equal(table.children.length,1);
  const cells = table.children[0].children;
  assert.equal(cells[0].textContent,new Date(1700000000000).toLocaleTimeString());
  assert.equal(cells[1].textContent,label);
  assert.equal(cells[2].textContent,'internal');
  if (tab === 3) assert.equal(cells[4].children[0].textContent,'Dismiss false positive');
}
const buttons = () => panel.children.filter(child => child.tag === 'button').map(button => button.textContent);
render(3,{findings:[],cursor:0,has_more:false});
assert.deepEqual(buttons(),[]);
render(3,{findings:[{first_seen:1700000000,provider:'internal',category:'email'}],cursor:1,has_more:false});
assert.deepEqual(buttons(),[]);
const findings=Array.from({length:100},(_,id)=>({id,first_seen:1700000000,provider:'internal',category:'email'}));
render(3,{findings,cursor:100,has_more:true});
assert.deepEqual(buttons(),['Next page']);
render(3,{findings,cursor:100,has_more:false});
assert.deepEqual(buttons(),[]);
assert.equal(eventDate({first_seen: 1700000000}).getTime(), 1700000000000);
assert.equal(eventDate({timestamp: 1700000000123}).getTime(), 1700000000123);
assert.equal(eventDate({timestamp: 0}).getTime(), 0);
