import test from 'node:test';
import assert from 'node:assert/strict';
import { mkdtemp,mkdir,writeFile,readFile,rm } from 'node:fs/promises';
import os from 'node:os';
import path from 'node:path';
import { verifyArchitecture } from '../src/architecture.js';
async function fixture(t,a="export const a=1;\n",b="import './a.js';\n",extra={}){
 const root=await mkdtemp(path.join(os.tmpdir(),'vsa-arch-'));t.after(()=>rm(root,{recursive:true,force:true}));
 await mkdir(path.join(root,'src'));await writeFile(path.join(root,'src/a.js'),a);await writeFile(path.join(root,'src/b.js'),b);
 const policy={format:'vsa-architecture-policy/v1',sourceRoots:['src'],modules:[{id:'a',include:['src/a.js'],allow:['node:crypto']},{id:'b',include:['src/b.js'],allow:[]}],rules:[{id:'A-B-FORBIDDEN',from:'a',to:'b',effect:'forbid'}],forbiddenDependencies:[],...extra};
 await writeFile(path.join(root,'policy.json'),JSON.stringify(policy));return root;
}
test('clean module graph produces valid report',async t=>{const root=await fixture(t);const r=await verifyArchitecture(root,'policy.json','report.json');assert.equal(r.report.valid,true);assert.equal(JSON.parse(await readFile(path.join(root,'report.json'),'utf8')).format,'vsa-architecture-report/v1');});
test('forbidden direction has stable rule id',async t=>{const root=await fixture(t,"import './b.js';");const r=await verifyArchitecture(root,'policy.json','report.json');assert.equal(r.report.issues[0].ruleId,'A-B-FORBIDDEN');});
test('cycle detection reports a component',async t=>{const root=await fixture(t,"import './b.js';","import './a.js';",{rules:[]});const r=await verifyArchitecture(root,'policy.json','report.json');assert.equal(r.report.issues.some(x=>x.kind==='circular-dependency'),true);});
test('forbidden external package is detected',async t=>{const root=await fixture(t,"import 'axios';","",{forbiddenDependencies:[{id:'NO-AXIOS',pattern:'axios'}]});const r=await verifyArchitecture(root,'policy.json','report.json');assert.equal(r.report.issues.some(x=>x.ruleId==='NO-AXIOS'),true);});
test('ambiguous module assignment is rejected',async t=>{const root=await fixture(t,undefined,undefined,{modules:[{id:'a',include:['src/**'],allow:[]},{id:'b',include:['src/a.js'],allow:[]}]});await assert.rejects(()=>verifyArchitecture(root,'policy.json','report.json'),/Ambiguous module assignment/);});
test('invalid policy schema is rejected',async t=>{const root=await fixture(t);await writeFile(path.join(root,'policy.json'),'{"format":"bad"}');await assert.rejects(()=>verifyArchitecture(root,'policy.json','report.json'),/missing or unsupported fields/);});
