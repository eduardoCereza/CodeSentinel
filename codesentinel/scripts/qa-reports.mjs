// JSON report normalization and explicit requirement-to-test traceability.
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const count=v=>Number.isSafeInteger(v)&&v>=0&&v<=1_000_000_000;
const casePattern=/^CASE-[A-Z0-9][A-Z0-9-]{0,47}$/;
const requirementPattern=/^REQ-[A-Z0-9][A-Z0-9-]{0,47}$/;
const statuses=new Set(['passed','failed','skipped','not-run','mixed']);
export function caseIds(name){
  if(typeof name!=='string'||name.length>8192)return [];
  return [...new Set([...name.matchAll(/\[(CASE-[A-Z0-9][A-Z0-9-]{0,47})\]/g)].map(m=>m[1]))].slice(0,50);
}
function fold(values){
  const set=new Set(values);
  if(set.has('failed'))return 'failed';
  if(set.size===1)return [...set][0];
  if(set.size>1)return 'mixed';
  return 'not-run';
}
export function combineCases(records){
  const byId=new Map();let truncated=false;
  for(const record of records){
    if(!casePattern.test(record?.id||'')||!statuses.has(record?.status))continue;
    if(!byId.has(record.id)&&byId.size>=2000){truncated=true;continue;}
    if(!byId.has(record.id))byId.set(record.id,new Set());
    byId.get(record.id).add(record.status);
  }
  return {records:[...byId].map(([id,set])=>({id,status:fold(set)})).sort((a,b)=>a.id.localeCompare(b.id)),truncated};
}
function testCounts(passed,failed,skipped,todo,cancelled,total,success){
  if(![passed,failed,skipped,todo,cancelled,total].every(count)||passed+failed+skipped+todo+cancelled!==total||typeof success!=='boolean')return null;
  if(success&&(failed||cancelled))return null;
  return {total,passed,failed,skipped,todo,cancelled,success};
}
export function normalizeTestReport(raw){
  if(!object(raw))return {status:'invalid',reason:'unsupported-test-report'};
  let counts,records=[],truncated=false,malformed=0,format;
  if(raw.format==='codesentinel-node-test-v1'){
    const c=raw.counts||{};
    counts=testCounts(c.passed,c.failed,c.skipped,c.todo,c.cancelled,c.tests,raw.success);
    if(!Array.isArray(raw.caseResults))return {status:'invalid',reason:'missing-case-results'};
    records=raw.caseResults.slice(0,10000);
    truncated=raw.truncated===true||raw.caseResults.length>10000;
    if(records.some(r=>!casePattern.test(r?.id||'')||!statuses.has(r?.status)))return {status:'invalid',reason:'invalid-case-results'};
    if(counts&&records.some(r=>(r.status==='passed'&&!counts.passed)||(r.status==='failed'&&!counts.failed)||(r.status==='skipped'&&!counts.skipped&&!counts.todo)))return {status:'invalid',reason:'case-outcome-contradicts-summary'};
    format='node-test';
  }else{
    counts=testCounts(raw.numPassedTests,raw.numFailedTests,raw.numPendingTests,raw.numTodoTests??0,0,raw.numTotalTests,raw.success);
    if(!Array.isArray(raw.testResults))return {status:'invalid',reason:'unsupported-jest-vitest-shape'};
    const suites=raw.testResults.slice(0,2500);
    truncated=suites.length<raw.testResults.length;
    let visits=0;const observed={passed:0,failed:0,skipped:0,todo:0};
    for(const suite of suites){
      if(!Array.isArray(suite?.assertionResults)){malformed++;continue;}
      for(const assertion of suite.assertionResults){
        if(visits++>=10000){truncated=true;break;}
        if(!object(assertion)){malformed++;continue;}
        const status=assertion.status==='passed'?'passed':assertion.status==='failed'?'failed':['pending','skipped','todo','disabled'].includes(assertion.status)?'skipped':null;
        if(!status){malformed++;continue;}
        observed[assertion.status==='todo'?'todo':status]++;
        for(const id of caseIds(assertion.title)){if(records.length>=10000){truncated=true;break;}records.push({id,status});}
      }
      if(visits>=10000)break;
    }
    if(counts&&Object.keys(observed).some(key=>observed[key]!==counts[key]))malformed++;
    format='jest-vitest-json';
  }
  if(!counts)return {status:'invalid',reason:'inconsistent-test-counts'};
  const cases=combineCases(records);
  truncated=truncated||cases.truncated;
  return {status:truncated||malformed?'partial':'completed',format,counts,caseResults:cases.records,truncated,malformed};
}
function metric(total,covered){
  if(!count(total)||!count(covered)||covered>total)return null;
  return {total,covered,percent:total?Math.round((covered/total)*10000)/100:null};
}
export function normalizeCoverage(raw){
  if(!object(raw))return {status:'invalid',reason:'unsupported-coverage-report'};
  let format,metrics={};
  if(object(raw.total)){
    format='istanbul-json-summary';
    for(const name of ['lines','branches','functions','statements']){
      if(raw.total[name]===undefined)continue;
      const m=metric(raw.total[name]?.total,raw.total[name]?.covered);
      if(!m)return {status:'invalid',reason:'inconsistent-coverage-counts'};
      metrics[name]=m;
    }
  }else if(object(raw.totals)){
    format='coverage-py-json';
    const t=raw.totals;
    metrics.lines=metric(t.num_statements,t.covered_lines);
    if(!metrics.lines)return {status:'invalid',reason:'inconsistent-line-coverage'};
    if(raw.meta?.branch_coverage===true || (raw.meta?.branch_coverage!==false && (t.num_branches!==undefined||t.covered_branches!==undefined))){
      metrics.branches=metric(t.num_branches,t.covered_branches);
      if(!metrics.branches)return {status:'invalid',reason:'inconsistent-branch-coverage'};
    }
  }else return {status:'invalid',reason:'unsupported-coverage-report'};
  if(!metrics.lines)return {status:'invalid',reason:'missing-line-coverage'};
  return {status:'completed',format,metrics};
}
export function evaluateCoverage(coverage,thresholds={}){
  const checks=[];
  for(const name of ['lines','branches']){
    const minimum=thresholds[name];
    if(minimum===undefined)continue;
    if(typeof minimum!=='number'||!Number.isFinite(minimum)||minimum<0||minimum>100)throw new Error('Invalid coverage threshold.');
    const m=coverage?.status==='completed'?coverage.metrics[name]:null;
    checks.push({metric:name,minimum,actual:m?.percent??null,
      outcome:!m?.total?'not-verified':(m.covered/m.total)*100>=minimum?'passed':'failed'});
  }
  return checks;
}
export function evaluateRequirements(raw,records=[]){
  if(!object(raw)||!Array.isArray(raw.requirements)||raw.requirements.length>1000)return {status:'invalid',reason:'invalid-requirements-contract'};
  const seen=new Set(),lookup=new Map(combineCases(records).records.map(r=>[r.id,r.status]));
  const requirements=[];
  for(const req of raw.requirements){
    if(!object(req)||!requirementPattern.test(req.id||'')||seen.has(req.id)||!Array.isArray(req.cases)||req.cases.length>100||
      req.cases.some(id=>typeof id!=='string'||!casePattern.test(id))||new Set(req.cases).size!==req.cases.length)return {status:'invalid',reason:'invalid-or-duplicate-requirement-or-case-id'};
    seen.add(req.id);
    const cases=req.cases.map(id=>({id,status:lookup.get(id)||'not-run'}));
    const outcome=!cases.length?'unmapped':cases.some(c=>c.status==='failed')?'failed':cases.every(c=>c.status==='passed')?'passed':'not-verified';
    requirements.push({id:req.id,cases,outcome});
  }
  return {status:'completed',requirements,counts:{
    total:requirements.length,passed:requirements.filter(r=>r.outcome==='passed').length,failed:requirements.filter(r=>r.outcome==='failed').length,
    unmapped:requirements.filter(r=>r.outcome==='unmapped').length,notVerified:requirements.filter(r=>r.outcome==='not-verified').length
  }};
}

