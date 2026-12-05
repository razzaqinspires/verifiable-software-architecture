import path from 'node:path';
import { lstat, mkdir, readFile, readdir, writeFile } from 'node:fs/promises';

const FORMAT = 'vsa-architecture-policy/v1';
const BUILTINS = new Set(['assert','buffer','child_process','crypto','events','fs','fs/promises','http','https','module','os','path','process','stream','url','util','worker_threads','zlib']);

function object(value, keys, label) {
  if (!value || typeof value !== 'object' || Array.isArray(value)) throw new Error(label + ' must be an object');
  const actual = Object.keys(value).sort(), expected = [...keys].sort();
  if (actual.length !== expected.length || actual.some((key,i)=>key!==expected[i])) throw new Error(label + ' has missing or unsupported fields');
}
function str(value,label) { if (typeof value !== 'string' || !value.trim()) throw new Error(label + ' must be a non-empty string'); }
function validate(p) {
  object(p,['format','sourceRoots','modules','rules','forbiddenDependencies'],'policy');
  if(p.format!==FORMAT) throw new Error('Unsupported architecture policy format');
  if(!Array.isArray(p.sourceRoots)||!p.sourceRoots.length) throw new Error('sourceRoots must be a non-empty array');
  p.sourceRoots.forEach((v,i)=>str(v,'sourceRoots['+i+']'));
  if(!Array.isArray(p.modules)||!p.modules.length) throw new Error('modules must be a non-empty array');
  const ids=new Set();
  p.modules.forEach((m,i)=>{
    object(m,['id','include','allow'],'modules['+i+']'); str(m.id,'module id');
    if(ids.has(m.id)) throw new Error('Duplicate module id: '+m.id); ids.add(m.id);
    if(!Array.isArray(m.include)||!m.include.length||!Array.isArray(m.allow)) throw new Error('Invalid module include/allow arrays');
    m.include.forEach(str); m.allow.forEach(str);
  });
  if(!Array.isArray(p.rules)||!Array.isArray(p.forbiddenDependencies)) throw new Error('rules and forbiddenDependencies must be arrays');
  const ruleIds=new Set();
  p.rules.forEach((r,i)=>{
    object(r,['id','from','to','effect'],'rules['+i+']');
    for(const k of ['id','from','to','effect']) str(r[k],k);
    if(ruleIds.has(r.id)) throw new Error('Duplicate rule id: '+r.id); ruleIds.add(r.id);
    if(!ids.has(r.from)||!ids.has(r.to)||!['allow','forbid'].includes(r.effect)) throw new Error('Invalid module rule: '+r.id);
  });
  p.forbiddenDependencies.forEach((r,i)=>{
    object(r,['id','pattern'],'forbiddenDependencies['+i+']'); str(r.id,'rule id'); str(r.pattern,'pattern');
  });
  return p;
}
function match(file,pattern) {
  if(pattern.endsWith('/**')) { const prefix=pattern.slice(0,-3).replace(/\/$/,''); return file===prefix||file.startsWith(prefix+'/'); }
  return file===pattern;
}
function owner(file,modules) {
  const found=modules.filter(m=>m.include.some(p=>match(file,p)));
  if(found.length>1) throw new Error('Ambiguous module assignment for '+file);
  return found[0]?.id??null;
}
async function scan(root,rel) {
  const full=path.join(root,rel), info=await lstat(full);
  if(info.isSymbolicLink()) throw new Error('Symbolic link rejected: '+rel);
  if(info.isFile()) return /\.(?:[cm]?js|jsx|[cm]?ts|tsx)$/.test(rel)?[rel]:[];
  if(!info.isDirectory()) return [];
  const out=[]; for(const name of (await readdir(full)).sort()) out.push(...await scan(root,path.posix.join(rel,name)));
  return out;
}
function imports(source) {
  const out=new Set(), patterns=[
    /\bimport\s+(?:[^'";]*?\s+from\s+)?['"]([^'"]+)['"]/g,
    /\bexport\s+[^'";]*?\s+from\s+['"]([^'"]+)['"]/g,
    /\bimport\s*\(\s*['"]([^'"]+)['"]\s*\)/g,
    /\brequire\s*\(\s*['"]([^'"]+)['"]\s*\)/g
  ];
  for(const re of patterns) for(const m of source.matchAll(re)) out.add(m[1]);
  return [...out].sort();
}
async function resolve(from,spec,known) {
  const base=path.posix.normalize(path.posix.join(path.posix.dirname(from),spec));
  const candidates=[base,...['.js','.mjs','.cjs','.jsx','.ts','.mts','.cts','.tsx'].map(e=>base+e),...['index.js','index.ts','index.mjs','index.cjs'].map(n=>path.posix.join(base,n))];
  return candidates.find(p=>known.has(p))??null;
}
function pkg(spec) { const a=spec.split('/'); return spec.startsWith('@')?a.slice(0,2).join('/'):a[0]; }
function cycles(edges) {
  const graph=new Map();
  for(const e of edges){if(!graph.has(e.from))graph.set(e.from,new Set());graph.get(e.from).add(e.to);}
  let n=0; const stack=[], active=new Set(), idx=new Map(), low=new Map(), found=[];
  function visit(v){
    idx.set(v,n);low.set(v,n++);stack.push(v);active.add(v);
    for(const w of graph.get(v)??[]){
      if(!idx.has(w)){visit(w);low.set(v,Math.min(low.get(v),low.get(w)));}
      else if(active.has(w))low.set(v,Math.min(low.get(v),idx.get(w)));
    }
    if(low.get(v)===idx.get(v)){const part=[];let w;do{w=stack.pop();active.delete(w);part.push(w);}while(w!==v);if(part.length>1||graph.get(v)?.has(v))found.push(part.sort());}
  }
  for(const v of graph.keys())if(!idx.has(v))visit(v);
  return found;
}
export async function verifyArchitecture(directory,policyPath='vsa.architecture.json',outputPath='.vsa/architecture-report.json'){
  const root=path.resolve(directory), policy=validate(JSON.parse(await readFile(path.resolve(root,policyPath),'utf8')));
  const files=[];
  for(const sourceRoot of policy.sourceRoots){
    const p=path.posix.normalize(sourceRoot);
    if(p==='.'||p.startsWith('../')||path.posix.isAbsolute(p))throw new Error('Unsafe source root: '+sourceRoot);
    try{files.push(...await scan(root,p));}catch(e){if(e.code!=='ENOENT')throw e;}
  }
  const all=[...new Set(files)].sort(), known=new Set(all), edges=[], issues=[], unassigned=[];
  for(const file of all){
    const from=owner(file,policy.modules); if(!from){unassigned.push(file);continue;}
    const source=await readFile(path.join(root,...file.split('/')),'utf8');
    for(const spec of imports(source)){
      if(spec.startsWith('.')){
        const target=await resolve(file,spec,known);
        if(!target){issues.push({ruleId:'VSA-ARCH-UNRESOLVED',kind:'unresolved-local-import',file,dependency:spec});continue;}
        const to=owner(target,policy.modules); if(to)edges.push({from,to,file,targetFile:target,specifier:spec,kind:'internal'});
      }else if(!spec.startsWith('/')){
        const name=pkg(spec), builtin=spec.startsWith('node:')||BUILTINS.has(spec);
        const dependency=spec.startsWith('node:')?spec:builtin?'node:'+spec:name;
        edges.push({from,to:dependency,file,targetFile:null,specifier:spec,kind:builtin?'builtin':'external'});
        for(const r of policy.forbiddenDependencies)if(dependency===r.pattern||name===r.pattern||spec===r.pattern)issues.push({ruleId:r.id,kind:'forbidden-dependency',module:from,file,dependency:spec});
        const allow=policy.modules.find(m=>m.id===from).allow;
        if(allow.length&&!allow.some(a=>a===dependency||a===name||a===spec))issues.push({ruleId:'VSA-ARCH-ALLOWLIST',kind:'dependency-not-allowed',module:from,file,dependency:spec});
      }
    }
  }
  for(const e of edges.filter(x=>x.kind==='internal')){
    const rule=policy.rules.find(r=>r.from===e.from&&r.to===e.to&&r.effect==='forbid');
    if(rule)issues.push({ruleId:rule.id,kind:'forbidden-module-dependency',file:e.file,targetFile:e.targetFile,from:e.from,to:e.to});
  }
  for(const component of cycles(edges.filter(e=>e.kind==='internal')))issues.push({ruleId:'VSA-ARCH-CYCLE',kind:'circular-dependency',modules:component});
  const report={format:'vsa-architecture-report/v1',policyFormat:FORMAT,generatedAt:new Date().toISOString(),valid:issues.length===0,summary:{scannedFiles:all.length,assignedFiles:all.length-unassigned.length,unassignedFiles:unassigned.length,dependencyEdges:edges.length,violations:issues.length},unassignedFiles:unassigned,edges,issues};
  const destination=path.resolve(root,outputPath);await mkdir(path.dirname(destination),{recursive:true});await writeFile(destination,JSON.stringify(report,null,2)+'\n');
  return {report,destination};
}
