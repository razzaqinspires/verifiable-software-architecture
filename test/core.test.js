import test from 'node:test'; import assert from 'node:assert/strict';
import {mkdtemp,mkdir,writeFile,rm} from 'node:fs/promises'; import os from 'node:os'; import path from 'node:path';
import {snapshotDirectory,createAttestation,verifyAttestation} from '../src/core.js';
async function fixture(fn){const d=await mkdtemp(path.join(os.tmpdir(),'vsa-'));try{await fn(d);}finally{await rm(d,{recursive:true,force:true});}}
test('snapshot is deterministic',()=>fixture(async d=>{await writeFile(path.join(d,'a'),'alpha');assert.equal((await snapshotDirectory(d)).rootDigest,(await snapshotDirectory(d)).rootDigest);}));
test('unchanged project verifies',()=>fixture(async d=>{await writeFile(path.join(d,'app.js'),'ok');await createAttestation(d);assert.equal((await verifyAttestation(d)).valid,true);}));
test('detects changed, missing and added files',()=>fixture(async d=>{await mkdir(path.join(d,'src'));await writeFile(path.join(d,'src/a.js'),'a');await writeFile(path.join(d,'gone'),'x');await createAttestation(d);await writeFile(path.join(d,'src/a.js'),'b');await rm(path.join(d,'gone'));await writeFile(path.join(d,'new'),'n');const r=await verifyAttestation(d);assert.equal(r.valid,false);assert.deepEqual(r.changed,['src/a.js']);assert.deepEqual(r.missing,['gone']);assert.deepEqual(r.added,['new']);}));
