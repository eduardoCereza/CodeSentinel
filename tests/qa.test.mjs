import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {inspectQA,testPath} from '../codesentinel/scripts/qa-analysis.mjs';
import {normalizeTestReport,normalizeCoverage,evaluateCoverage,evaluateRequirements,combineCases} from '../codesentinel/scripts/qa-reports.mjs';
import {nodeTestInvocation,runNodeTests} from '../codesentinel/scripts/qa-runner.mjs';
import {parseQAArgs,qaProject} from '../codesentinel/scripts/qa.mjs';
import {parseArgs,integrateProject} from '../codesentinel/scripts/integrate.mjs';
import {validateReport} from '../codesentinel/scripts/validate-report.mjs';

function fixture(fn){
  const base=fs.realpathSync(os.tmpdir()),root=fs.mkdtempSync(path.join(base,'codesentinel-qa-'));
  const write=(rel,content)=>{const file=path.join(root,rel);fs.mkdirSync(path.dirname(file),{recursive:true});fs.writeFileSync(file,content);return file;};
  try{return fn(root,write);}
  finally{
    const resolved=fs.realpathSync(root);
    if(path.dirname(resolved)!==base||!path.basename(resolved).startsWith('codesentinel-qa-'))throw new Error('Unsafe fixture cleanup.');
    fs.rmSync(resolved,{recursive:true,force:true});
  }
}
const marker='SYNTHETIC_PRIVATE_VALUE_DO_NOT_EMIT';
const testReport=()=>({
  numTotalTests:3,numPassedTests:1,numFailedTests:1,numPendingTests:1,numTodoTests:0,success:false,
  testResults:[{name:marker,assertionResults:[
    {title:'[CASE-LOGIN] '+marker,status:'passed',failureMessages:[marker]},
    {title:'[CASE-BOUNDARY] '+marker,status:'failed',failureMessages:[marker]},
    {title:'[CASE-ACCESS] '+marker,status:'pending'}
  ]}]
});
const goodReport=()=>({numTotalTests:1,numPassedTests:1,numFailedTests:0,numPendingTests:0,numTodoTests:0,success:true,testResults:[{assertionResults:[{title:'[CASE-LOGIN] '+marker,status:'passed'}]}]});
const coverage=()=>({total:{lines:{total:10,covered:8,pct:100},branches:{total:4,covered:3,pct:75},statements:{total:10,covered:8},functions:{total:0,covered:0}}});
const contract=()=>({requirements:[{id:'REQ-AUTH',cases:['CASE-LOGIN','CASE-ACCESS']},{id:'REQ-BOUND',cases:['CASE-BOUNDARY']},{id:'REQ-UNMAPPED',cases:[]}]});

test('QA static heuristics identify eight intended risk patterns without quoting source',()=>fixture((root,write)=>{
  write('src/service.js','try { work() } catch(e) {}\nitems.forEach(async item => handle(item));\nconst data="'+marker+'";');
  write('src/service.py','def func(value=[]):\n    try: action()\n    except Exception: pass\n');
  write('tests/service.test.js','test.only("focus",()=>{});\ntest.skip("skip",()=>{});\nexpect(true).toBe(true);\n');
  write('tests/test_service.py','import pytest\n@pytest.mark.skip\n');
  write('package.json',JSON.stringify({devDependencies:{vitest:'1'},scripts:{test:marker}}));
  const result=inspectQA(root);
  assert.deepEqual(new Set(result.findings.map(f=>f.ruleId)),new Set(['QA-TEST-001','QA-TEST-002','QA-TEST-003','QA-TEST-004','QA-CODE-001','QA-CODE-002','QA-CODE-003','QA-CODE-004']));
  assert.equal(result.structure.javascript.sourceCandidates,1);
  assert.equal(result.structure.python.testCandidates,1);
  assert(result.structure.frameworkHints.includes('vitest'));
  assert(!JSON.stringify(result).includes(marker));
}));
test('safe alternatives and test-support files are distinguished, no test-file evidence is informational only',()=>fixture((root,write)=>{
  write('src/app.js','// catch(e) {}\nfor (const item of items) { await work(item); }');
  write('src/app.py','def func(value=None):\n    if value is None: value=[]\n');
  write('tests/helpers.js','const helper=()=>{};');
  write('tests/conftest.py','import pytest\n');
  write('examples/demo.test.js','test.only("demo",()=>{});');
  const result=inspectQA(root);
  assert(!testPath('tests/helpers.js'));assert(!testPath('examples/demo.test.js'));
  assert.equal(result.findings.length,2);
  assert(result.findings.every(f=>f.ruleId==='QA-COVERAGE-001'&&f.status==='informational'));
}));

test('malformed package manifests are reported rather than silently ignored',()=>fixture((root,write)=>{
  write('package.json','{"test":"'+marker+'", broken}');
  const report=inspectQA(root);
  assert.equal(report.structure.invalidPackageManifests,1);
  assert.equal(report.findings.filter(f=>f.ruleId==='QA-MANIFEST-001').length,1);
  assert(!JSON.stringify(report).includes(marker));
}));
test('Jest/Vitest report normalization retains only counts and explicit case IDs',()=>{
  const result=normalizeTestReport(testReport());
  assert.equal(result.status,'completed');assert.equal(result.counts.failed,1);
  assert.deepEqual(result.caseResults,[{id:'CASE-ACCESS',status:'skipped'},{id:'CASE-BOUNDARY',status:'failed'},{id:'CASE-LOGIN',status:'passed'}]);
  assert(!JSON.stringify(result).includes(marker));
  const bad=testReport();bad.numTotalTests=999;
  assert.equal(normalizeTestReport(bad).status,'invalid');
  const incomplete=goodReport();incomplete.testResults[0].assertionResults=[];
  assert.equal(normalizeTestReport(incomplete).status,'partial');
  const contradictory={format:'codesentinel-node-test-v1',counts:{tests:1,passed:1,failed:0,skipped:0,todo:0,cancelled:0},success:true,caseResults:[{id:'CASE-FAIL',status:'failed'}]};
  assert.equal(normalizeTestReport(contradictory).status,'invalid');
});
test('coverage is recomputed from counts; unavailable and zero metrics cannot satisfy thresholds',()=>{
  const normalized=normalizeCoverage(coverage());
  assert.equal(normalized.metrics.lines.percent,80);
  assert.equal(normalized.metrics.functions.percent,null);
  assert.deepEqual(evaluateCoverage(normalized,{lines:85,branches:70}).map(x=>x.outcome),['failed','passed']);
  assert.deepEqual(evaluateCoverage({status:'not-requested'},{lines:0}).map(x=>x.outcome),['not-verified']);
  const invalid=coverage();invalid.total.lines.covered=11;
  assert.equal(normalizeCoverage(invalid).status,'invalid');
  const py=normalizeCoverage({meta:{branch_coverage:false},totals:{num_statements:10,covered_lines:5,num_branches:0,covered_branches:0}});
  assert.equal(py.metrics.lines.percent,50);assert.equal(py.metrics.branches,undefined);
  assert.equal(evaluateCoverage(py,{branches:0})[0].outcome,'not-verified');
});
test('requirements traceability treats failing, skipped, missing, mixed and unmapped cases conservatively',()=>{
  const records=normalizeTestReport(testReport()).caseResults;
  const result=evaluateRequirements(contract(),records);
  assert.deepEqual(result.requirements.map(r=>r.outcome),['not-verified','failed','unmapped']);
  assert.equal(evaluateRequirements({requirements:[{id:'REQ-A',cases:['CASE-LOGIN']}]},[{id:'CASE-LOGIN',status:'passed'}]).requirements[0].outcome,'passed');
  assert.equal(combineCases([{id:'CASE-X',status:'passed'},{id:'CASE-X',status:'skipped'}]).records[0].status,'mixed');
  assert.equal(combineCases([{id:'CASE-X',status:'passed'},{id:'CASE-X',status:'failed'}]).records[0].status,'failed');
  assert.equal(evaluateRequirements({requirements:[{id:'bad',cases:[]}]},[]).status,'invalid');
});
test('QA report stays schema-valid and gate evaluates only requested evidence',()=>fixture((root,write)=>{
  write('src/app.js','export const x=1;');
  const plain=qaProject({root});
  assert.equal(plain.qa.gate,'not-configured');
  assert.equal(plain.tests[0].status,'not-run');
  assert.deepEqual(validateReport(plain),[]);
  const data={result:testReport(),coverage:coverage(),contract:contract()};
  const report=qaProject({root,testReports:['result'],coverageReport:'coverage',thresholds:{lines:85},requirements:'contract'},{read:n=>data[n]});
  assert.equal(report.qa.gate,'review-required');
  assert.equal(report.tests[0].status,'failed');
  assert(report.findings.some(f=>f.ruleId==='QA-RESULT-001'));
  assert(report.findings.some(f=>f.ruleId==='QA-RESULT-003'));
  assert(report.findings.some(f=>f.ruleId==='QA-RESULT-004'));
  assert.deepEqual(validateReport(report),[]);
  assert(!JSON.stringify(report).includes(marker));
  const passes=qaProject({root,testReports:['good'],coverageReport:'coverage',thresholds:{lines:80},requirements:'mapped'},{read:n=>n==='good'?goodReport():n==='mapped'?{requirements:[{id:'REQ-A',cases:['CASE-LOGIN']}]}:coverage()});
  assert.equal(passes.qa.gate,'passed');
  assert.equal(passes.qa.requirements.counts.passed,1);
  const noThreshold=qaProject({root,coverageReport:'coverage'},{read:()=>coverage()});
  assert.equal(noThreshold.qa.gate,'observed-only');
}));
test('invalid or partial inputs never produce a passing gate or verify cases',()=>fixture(root=>{
  const result=qaProject({root,testReports:['bad'],requirements:'contract',thresholds:{lines:80}},{read:name=>name==='bad'?{...goodReport(),numPassedTests:9}:{requirements:[{id:'REQ-A',cases:['CASE-LOGIN']}]}});
  assert.equal(result.qa.gate,'review-required');
  assert.equal(result.qa.requirements.counts.notVerified,1);
  assert.equal(result.qa.coverageChecks[0].outcome,'not-verified');
}));
test('runner requires explicit opt-in and refuses traversal and non-test paths',()=>fixture((root,write)=>{
  write('tests/pass.test.mjs','');
  write('src/app.js','');
  assert.throws(()=>parseQAArgs([root,'--test-file','tests/pass.test.mjs']),/requires/);
  assert.throws(()=>parseQAArgs([root,'--run-node-tests']),/requires/);
  assert.throws(()=>parseQAArgs([root,'--min-lines','101']),/between/);
  assert.throws(()=>nodeTestInvocation(root,['../outside.test.mjs']),/within/);
  assert.throws(()=>nodeTestInvocation(root,['src/app.js']),/within/);
  const inv=nodeTestInvocation(root,['tests/pass.test.mjs']);
  assert(inv.args.includes('--test'));assert(inv.args.some(v=>v.startsWith('--test-reporter=file:')));
}));
test('actual isolated synthetic Node tests produce sanitized aggregate and case-level passed/failed evidence',()=>fixture((root,write)=>{
  write('tests/synthetic.test.mjs',[
    "import test from 'node:test';",
    "import assert from 'node:assert/strict';",
    "test('[CASE-PASS] pass',()=>{console.log('"+marker+"');assert.equal(1,1)});",
    "test('[CASE-FAIL] fail',()=>{assert.fail('"+marker+"')});",
    "test('[CASE-SKIP] skip',{skip:true},()=>{});"
  ].join('\n'));
  const result=runNodeTests(root,['tests/synthetic.test.mjs']);
  assert.equal(result.status,'completed',JSON.stringify(result));
  assert.equal(result.counts.passed,1);assert.equal(result.counts.failed,1);assert.equal(result.counts.skipped,1);
  assert.equal(result.caseResults.find(r=>r.id==='CASE-PASS')?.status,'passed');
  assert.equal(result.caseResults.find(r=>r.id==='CASE-FAIL')?.status,'failed');
  assert.equal(result.caseResults.find(r=>r.id==='CASE-SKIP')?.status,'skipped');
  assert(!JSON.stringify(result).includes(marker));
}));
test('unified security report can opt in to QA without losing scanner status or schema',()=>fixture((root,write)=>{
  write('src/app.js',"process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';\ntry { work() } catch(e) {}");
  const options=parseArgs([root,'--qa','--qa-min-lines','80']);
  const result=integrateProject(options);
  assert.equal(result.engineVersion,'0.4.0');
  assert.equal(result.qa.gate,'review-required');
  assert(result.findings.some(f=>f.ruleId==='CS-TLS-001'));
  assert(result.findings.some(f=>f.ruleId==='QA-CODE-001'));
  assert(result.integrations.every(t=>t.status==='not-requested'));
  assert.deepEqual(validateReport(result),[]);
}));
test('QA CLI returns review-required code 2 and never leaks imported raw diagnostic values',()=>fixture((root,write)=>fixture((output,outWrite)=>{
  const script=fileURLToPath(new URL('../codesentinel/scripts/qa.mjs',import.meta.url));
  const report=outWrite('test-results.json',JSON.stringify(testReport()));
  const cli=spawnSync(process.execPath,[script,root,'--test-report',report],{encoding:'utf8'});
  assert.equal(cli.status,2,cli.stderr);
  assert.equal(JSON.parse(cli.stdout).qa.gate,'review-required');
  assert(!cli.stdout.includes(marker));assert(!cli.stderr.includes(marker));
})));

