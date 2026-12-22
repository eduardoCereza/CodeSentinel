import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {runBenchmark,score,validateCorpus,summarizeProject} from '../benchmarks/run-benchmark.mjs';
import {matchesCodePattern} from '../codesentinel/scripts/lexical-guard.mjs';
import {auditProject} from '../codesentinel/scripts/audit.mjs';
import {inspectQA} from '../codesentinel/scripts/qa-analysis.mjs';
const corpus=JSON.parse(fs.readFileSync(new URL('../benchmarks/corpus.json',import.meta.url),'utf8'));

function fixture(fn){
  const parent=fs.realpathSync(os.tmpdir()),root=fs.mkdtempSync(path.join(parent,'codesentinel-benchmark-test-'));
  const write=(relative,source)=>{const dest=path.join(root,relative);fs.mkdirSync(path.dirname(dest),{recursive:true});fs.writeFileSync(dest,source);};
  try{return fn(root,write);}
  finally{
    const resolved=fs.realpathSync(root);
    if(path.dirname(resolved)!==parent||!path.basename(resolved).startsWith('codesentinel-benchmark-test-'))throw new Error('Unsafe fixture cleanup.');
    fs.rmSync(resolved,{recursive:true,force:true});
  }
}
test('benchmark core covers all registered single-file security and QA rule pairs and labels',()=>{
  assert.deepEqual(validateCorpus(corpus),[]);
  const r=runBenchmark(corpus);
  assert.equal(r.score.core.cases,42);
  assert.equal(r.score.core.TP,21);assert.equal(r.score.core.TN,21);
  assert.equal(r.coreGate,'passed');
  assert.equal(r.coverage.securityCoreRules,12);assert.equal(r.coverage.qaCoreRules,9);
  assert.equal(r.score.core.locationAccuracy,100);
  assert.equal(r.score.challenge.cases,10);
  assert.equal(r.score.overall.cases,52);
  assert.equal(r.score.overall.scored,52);
  assert.equal(r.score.overall.FP,0);
  // Challenge misses remain visible, but later detector improvements are allowed.
  assert.equal(r.score.challenge.scored,10);
  assert(r.score.challenge.FN<=5);
  for(const row of r.results.filter(c=>c.outcome==='FN'))assert(r.discrepancies.includes(row.id));
});
test('score calculations use labeled case denominators and retain unscored cases',()=>{
  const r=score([
    {outcome:'TP',expectedLine:2,lineMatched:true},
    {outcome:'FP',expectedLine:null},
    {outcome:'TN',expectedLine:null},
    {outcome:'FN',expectedLine:1},
    {outcome:'unscored',expectedLine:null}
  ]);
  assert.equal(r.cases,5);assert.equal(r.scored,4);assert.equal(r.unscored,1);
  assert.equal(r.precision,50);assert.equal(r.recall,50);assert.equal(r.specificity,50);
  assert.equal(r.accuracy,50);assert.equal(r.f1,50);assert.equal(r.locationAccuracy,100);
  assert.equal(score([]).precision,null);assert.equal(score([]).accuracy,null);
});
test('corpus parser rejects path traversal, duplicate IDs, unknown rules and invalid line labels',()=>{
  const base=structuredClone(corpus);
  base.cases[0].file='../outside.js';
  assert(validateCorpus(base).some(e=>e.includes('unsafe')));
  const dup=structuredClone(corpus);dup.cases[1].id=dup.cases[0].id;
  assert(validateCorpus(dup).some(e=>e.includes('duplicate')));
  const bad=structuredClone(corpus);bad.cases[0].ruleId='DOES-NOT-EXIST';
  assert(validateCorpus(bad).some(e=>e.includes('unknown')));
  const line=structuredClone(corpus);line.cases[1].expectedLine=99;
  assert(validateCorpus(line).some(e=>e.includes('line')));
  assert.throws(()=>runBenchmark(base),/validation failed/);
});
test('lexical guard suppresses an inert string but preserves an actual structural occurrence later in the same line',()=>{
  const pattern=/\bwork\s*\(/;
  assert.equal(matchesCodePattern('const doc = "work()";',pattern),false);
  assert.equal(matchesCodePattern('const doc = "work()"; work();',pattern),true);
  assert.equal(matchesCodePattern('const doc = "escaped \\" work()";',pattern),false);
  assert.equal(matchesCodePattern("const doc = 'work()'; work();",pattern),true);
});
test('lexical guard reduces inert structural candidates without disabling literal credential heuristics',()=>fixture((root,write)=>{
  write('src/client.js',"const sample = \"process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0'\";\nconst apiKey = 'synthetic-benchmark-credential-not-real';\nprocess.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\n");
  write('src/quality.js','const doc = "try { f() } catch(err) {}";\ntry { f() } catch(err) {}\n');
  const security=auditProject(root).findings;
  assert.equal(security.filter(f=>f.ruleId==='CS-TLS-001').length,1);
  assert.equal(security.find(f=>f.ruleId==='CS-TLS-001').location.line,3);
  assert.equal(security.filter(f=>f.ruleId==='CS-SECRET-001').length,1);
  const quality=inspectQA(root).findings;
  assert.equal(quality.filter(f=>f.ruleId==='QA-CODE-001').length,1);
  assert.equal(quality.find(f=>f.ruleId==='QA-CODE-001').location.line,2);
}));
test('real-project summary preserves scope and external scanner availability without claiming accuracy',()=>fixture((root,write)=>{
  write('src/app.js','const a=1;');
  write('tests/app.test.js','test("example",()=>{});');
  const review=summarizeProject(root);
  assert.equal(review.type,'local-project-static-review');
  assert.equal(review.securityFiles,2);assert.equal(review.qaFiles,2);
  assert(review.scannerStatuses.every(s=>s.status==='not-requested'));
  assert.equal(review.qaGate,'not-configured');
  assert(!Object.hasOwn(review,'accuracy'));
}));
test('benchmark CLI emits valid scorecard with strict core gate',()=>{
  const script=fileURLToPath(new URL('../benchmarks/run-benchmark.mjs',import.meta.url));
  const result=spawnSync(process.execPath,[script,'--strict-core'],{encoding:'utf8',timeout:120000,maxBuffer:16*1024*1024});
  assert.equal(result.status,0,result.stderr);
  assert.equal(JSON.parse(result.stdout).coreGate,'passed');
});

