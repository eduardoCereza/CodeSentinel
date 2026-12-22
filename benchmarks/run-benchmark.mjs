#!/usr/bin/env node
// Evaluate explicitly labeled static patterns; never execute fixture code.
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath,pathToFileURL} from 'node:url';
import {auditProject} from '../codesentinel/scripts/audit.mjs';
import {inspectQA} from '../codesentinel/scripts/qa-analysis.mjs';
import {integrateProject} from '../codesentinel/scripts/integrate.mjs';
import {rules} from '../codesentinel/scripts/audit-rules.mjs';

const knownSecurity=new Set(rules.map(r=>r.id));
const knownQA=new Set(['QA-TEST-001','QA-TEST-002','QA-TEST-003','QA-TEST-004','QA-CODE-001','QA-CODE-002','QA-CODE-003','QA-CODE-004','QA-MANIFEST-001']);
const maxCases=200,maxSourceBytes=64*1024;
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const knownDomain={security:knownSecurity,qa:knownQA};

export function validateCorpus(corpus){
  const errors=[],ids=new Set();
  if(!object(corpus)||corpus.schemaVersion!=='1.0'||typeof corpus.corpusVersion!=='string'||!Array.isArray(corpus.cases)||!corpus.cases.length||corpus.cases.length>maxCases)return ['Invalid benchmark corpus structure.'];
  for(const [i,c] of corpus.cases.entries()){
    const label='Case '+(i+1);
    if(!object(c)){errors.push(label+': invalid object.');continue;}
    if(typeof c.id!=='string'||!/^[a-z0-9][a-z0-9-]{0,79}$/.test(c.id)||ids.has(c.id))errors.push(label+': invalid or duplicate case ID.');
    ids.add(c.id);
    if(!Object.hasOwn(knownDomain,c.domain)||!knownDomain[c.domain].has(c.ruleId))errors.push(label+': unknown domain/rule.');
    if(!['core','challenge'].includes(c.band)||!['positive','negative'].includes(c.label))errors.push(label+': invalid band/label.');
    if(typeof c.file!=='string'||c.file.length>200||!/^[A-Za-z0-9_.\/-]+$/.test(c.file)||c.file.split('/').some(s=>!s||s==='.'||s==='..')||path.isAbsolute(c.file)||path.win32.isAbsolute(c.file))errors.push(label+': unsafe fixture path.');
    if(typeof c.source!=='string'||Buffer.byteLength(c.source,'utf8')>maxSourceBytes)errors.push(label+': missing or oversized fixture source.');
    if(c.expectedLine!==null&&(!Number.isSafeInteger(c.expectedLine)||c.expectedLine<1||typeof c.source!=='string'||c.expectedLine>c.source.split(/\r\n|\r|\n/).length||c.label==='negative'))errors.push(label+': invalid expected line.');
  }
  return errors;
}

function classification(c,found){
  return c.label==='positive'?(found?'TP':'FN'):(found?'FP':'TN');
}
const ratio=(numerator,denominator)=>denominator?Math.round((numerator/denominator)*10000)/100:null;
export function score(results){
  const counts={TP:0,TN:0,FP:0,FN:0,unscored:0};
  let lineChecks=0,lineMatches=0;
  for(const row of results){
    if(Object.hasOwn(counts,row.outcome))counts[row.outcome]++;else counts.unscored++;
    if(row.outcome==='TP'&&row.expectedLine!==null){lineChecks++;if(row.lineMatched)lineMatches++;}
  }
  const {TP,TN,FP,FN}=counts;
  return {cases:results.length,scored:TP+TN+FP+FN,...counts,
    precision:ratio(TP,TP+FP),recall:ratio(TP,TP+FN),specificity:ratio(TN,TN+FP),
    falsePositiveRate:ratio(FP,FP+TN),falseNegativeRate:ratio(FN,FN+TP),
    accuracy:ratio(TP+TN,TP+TN+FP+FN),f1:ratio(2*TP,2*TP+FP+FN),
    locationAccuracy:ratio(lineMatches,lineChecks),locationChecks:lineChecks};
}
export function runBenchmark(corpus){
  const errors=validateCorpus(corpus);
  if(errors.length)throw new Error('Benchmark corpus validation failed.');
  const parent=fs.realpathSync(os.tmpdir());
  const root=fs.mkdtempSync(path.join(parent,'codesentinel-benchmark-'));
  const rows=[];
  try{
    for(const c of corpus.cases){
      const caseRoot=path.join(root,c.id);
      const target=path.join(caseRoot,...c.file.split('/'));
      fs.mkdirSync(path.dirname(target),{recursive:true});
      fs.writeFileSync(target,c.source,'utf8');
      const report=c.domain==='security'?auditProject(caseRoot):inspectQA(caseRoot);
      const scan=report.scan;
      const matches=report.findings.filter(f=>f.ruleId===c.ruleId&&f.location?.path===c.file);
      const valid=scan.filesScanned===1&&!scan.truncated&&!scan.omitted.unreadable&&!scan.omitted.longLines&&!scan.omitted.oversized;
      const outcome=valid?classification(c,matches.length>0):'unscored';
      const others=report.findings.filter(f=>!matches.includes(f)).map(f=>f.ruleId).filter(Boolean).sort();
      rows.push({id:c.id,band:c.band,domain:c.domain,ruleId:c.ruleId,expected:c.label,outcome,
        expectedLine:c.expectedLine,matchedLocations:matches.map(f=>f.location.line),
        lineMatched:c.expectedLine===null?null:matches.some(f=>f.location.line===c.expectedLine),
        otherFindingRuleIds:others});
    }
  }finally{
    const resolved=fs.realpathSync(root);
    if(path.dirname(resolved)!==parent||!path.basename(resolved).startsWith('codesentinel-benchmark-'))throw new Error('Unsafe fixture cleanup.');
    fs.rmSync(resolved,{recursive:true,force:true});
  }
  const core=rows.filter(r=>r.band==='core'),challenge=rows.filter(r=>r.band==='challenge');
  const byRule={};
  for(const id of [...new Set(rows.map(r=>r.ruleId))].sort())byRule[id]=score(rows.filter(r=>r.ruleId===id));
  const coreScore=score(core),all=score(rows);
  const coverage={securityCoreRules:new Set(core.filter(r=>r.domain==='security').map(r=>r.ruleId)).size,
    qaCoreRules:new Set(core.filter(r=>r.domain==='qa').map(r=>r.ruleId)).size,
    unsupportedProjectLevelChecks:['QA-COVERAGE-001']};
  return {schemaVersion:'1.0',corpusVersion:corpus.corpusVersion,benchmarkType:'original-static-synthetic-fixtures',
    metricUnits:'percent (null when denominator is zero)',score:{overall:all,core:coreScore,challenge:score(challenge),security:score(rows.filter(r=>r.domain==='security')),qa:score(rows.filter(r=>r.domain==='qa')),byRule},
    coverage,coreGate:coreScore.FP===0&&coreScore.FN===0&&coreScore.unscored===0&&coreScore.locationAccuracy===100?'passed':'review-required',
    discrepancies:rows.filter(r=>['FP','FN','unscored'].includes(r.outcome)||(r.outcome==='TP'&&r.expectedLine!==null&&!r.lineMatched)).map(r=>r.id),
    results:rows,
    limitations:['Labels describe intended candidate detection, not runtime exploitability, confirmed vulnerabilities or generalization to arbitrary code.',
      'Core cases are intentionally matched to documented heuristics; challenge cases are separate and include equivalent multiline/indirect patterns and inert strings.',
      'Only the selected rule and fixture file are scored per case. Other detected rule IDs are listed but not treated as labeled false positives.',
      'This is not an official OWASP Benchmark score and does not execute vulnerable code, external scanners or project tests.']};
}
export function summarizeProject(root){
  const report=integrateProject({root,qa:{root}});
  const byContext={testOrExample:0,other:0,withoutLocation:0};
  for(const f of report.findings){
    if(!f.location)byContext.withoutLocation++;
    else if(f.context==='test-or-example-path'||/(?:^|\/)(?:benchmarks?|tests?|fixtures?|examples?)(?:\/|$)/i.test(f.location.path))byContext.testOrExample++;
    else byContext.other++;
  }
  return {
    type:'local-project-static-review',summary:report.summary,byContext,
    securityFiles:report.scan.filesScanned,qaFiles:report.qa.scan.filesScanned,
    scannerStatuses:report.integrations.map(i=>({tool:i.tool,status:i.status})),
    qaGate:report.qa.gate,
    candidates:report.findings.map(f=>({ruleId:f.ruleId||null,status:f.status,location:f.location||null,context:f.context||null})),
    limitation:'Unlabeled observations on a real local project cannot be converted to accuracy or vulnerability counts; fixtures and production files require manual context.'
  };
}
const usage='Usage: node benchmarks/run-benchmark.mjs [--strict-core] [--project <explicit-local-root>]\nOutputs a JSON scorecard; fixture source is never executed.';
if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href){
  try{
    let strict=false,project;
    for(let i=2;i<process.argv.length;i++){
      const flag=process.argv[i];
      if(flag==='--strict-core'&&!strict)strict=true;
      else if(flag==='--project'&&!project&&process.argv[i+1]&&!process.argv[i+1].startsWith('--'))project=process.argv[++i];
      else if(flag==='--help'&&process.argv.length===3){console.log(usage);process.exit(0);}
      else throw new Error('Unknown or duplicate benchmark option.');
    }
    const corpus=JSON.parse(fs.readFileSync(fileURLToPath(new URL('./corpus.json',import.meta.url)),'utf8'));
    const scorecard=runBenchmark(corpus);
    if(project)scorecard.project=summarizeProject(project);
    console.log(JSON.stringify(scorecard,null,2));
    if(strict&&scorecard.coreGate!=='passed')process.exitCode=2;
  }catch{
    console.error('CodeSentinel benchmark failed. Check the corpus and explicit project path. Raw diagnostics withheld.');console.error(usage);process.exitCode=1;
  }
}

