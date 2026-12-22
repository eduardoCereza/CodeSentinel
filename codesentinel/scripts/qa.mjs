#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {inspectQA} from './qa-analysis.mjs';
import {normalizeTestReport,normalizeCoverage,evaluateCoverage,evaluateRequirements} from './qa-reports.mjs';
import {readReport} from './scanner-runner.mjs';
import {runNodeTests} from './qa-runner.mjs';
import {validateReport} from './validate-report.mjs';

const thresholdValue=v=>{
  if(typeof v!=='string'||!/^\d+(?:\.\d+)?$/.test(v)||Number(v)>100)throw new Error('Coverage threshold must be between 0 and 100.');
  return Number(v);
};
export function parseQAArgs(argv){
  if(!argv.length||!argv[0]||argv[0].startsWith('-'))throw new Error('Explicit project root required.');
  const options={root:argv[0],testReports:[],testFiles:[],thresholds:{},runNode:false};
  for(let i=1;i<argv.length;i++){
    const flag=argv[i];
    if(flag==='--run-node-tests'){if(options.runNode)throw new Error('Duplicate run flag.');options.runNode=true;continue;}
    const v=argv[++i];
    if(!v||v.startsWith('--'))throw new Error('Incomplete QA flag.');
    if(flag==='--test-report')options.testReports.push(v);
    else if(flag==='--test-file')options.testFiles.push(v);
    else if(flag==='--coverage-report'&&!options.coverageReport)options.coverageReport=v;
    else if(flag==='--requirements'&&!options.requirements)options.requirements=v;
    else if(flag==='--min-lines'&&options.thresholds.lines===undefined)options.thresholds.lines=thresholdValue(v);
    else if(flag==='--min-branches'&&options.thresholds.branches===undefined)options.thresholds.branches=thresholdValue(v);
    else throw new Error('Unknown or duplicate QA option.');
  }
  if(options.testReports.length>8||options.testFiles.length>50||new Set(options.testReports).size!==options.testReports.length)throw new Error('QA input limit exceeded or duplicate report.');
  if(options.runNode!==Boolean(options.testFiles.length))throw new Error('Node test execution requires --run-node-tests and explicit --test-file arguments.');
  return options;
}

function aggregateFinding(id,title,evidence,outcome){
  const severity=outcome==='failed'?'medium':'info',status=outcome==='failed'?'suspected':'informational';
  return {ruleId:id,title,domain:'quality-assurance',severity,status,confidence:outcome==='failed'?'medium':'low',priority:outcome==='failed'?'P2':'P3',
    evidence,location:null,impact:'The supplied QA evidence does not demonstrate full satisfaction of an expected behavior or criterion.',
    recommendation:'Review the relevant requirement, test or coverage criterion; correct any verified defect and regenerate trustworthy test evidence.',
    verification:'Proposed, not executed: repeat the relevant authorized tests on the intended project revision.',
    references:[],sources:[{tool:'codesentinel-qa',mode:'quality-evidence',ruleId:id,reportedSeverity:severity.toUpperCase()}]};
}
function resultTest(r,index){
  const c=r.counts;
  const status=r.status!=='completed'||!c||!c.total?'blocked':!c.success||c.failed||c.cancelled?'failed':c.passed?'passed':'blocked';
  const details=c?'Observed summary ('+r.mode+'): '+c.total+' total, '+c.passed+' passed, '+c.failed+' failed, '+c.skipped+' skipped, '+c.todo+' todo, '+c.cancelled+' cancelled. Report status: '+r.status+'.':
    'No accepted result. Report status: '+r.status+'.';
  return {name:'QA test result '+(index+1),status,details};
}
export function qaProject(options,{read=readReport,execute=runNodeTests}={}){
  const root=fs.realpathSync(options.root);
  if(!fs.statSync(root).isDirectory())throw new Error('Project root must be a directory.');
  const files=options.testFiles||[],imports=options.testReports||[];
  if(!Array.isArray(files)||!Array.isArray(imports)||files.length>50||imports.length>8||Boolean(options.runNode)!==Boolean(files.length))throw new Error('Invalid QA execution or input options.');
  const staticResult=inspectQA(root);
  const findings=[...staticResult.findings];
  const results=[];
  for(const file of imports){
    try{results.push({...normalizeTestReport(read(file)),mode:'imported'});}
    catch{results.push({status:'invalid',reason:'unreadable-or-malformed-test-report',mode:'imported'});}
  }
  if(options.runNode)results.push(execute(root,files));
  let coverage={status:'not-requested'};
  if(options.coverageReport){
    try{coverage=normalizeCoverage(read(options.coverageReport));}
    catch{coverage={status:'invalid',reason:'unreadable-or-malformed-coverage-report'};}
  }
  const thresholds=options.thresholds||{};
  const checks=evaluateCoverage(coverage,thresholds);
  // Incomplete reports may contain useful failure clues but cannot certify case passage.
  const caseRecords=results.flatMap(r=>r.status==='completed'?r.caseResults||[]:[]);
  let contract={status:'not-requested'};
  if(options.requirements){
    try{contract=evaluateRequirements(read(options.requirements),caseRecords);}
    catch{contract={status:'invalid',reason:'unreadable-or-malformed-requirements-contract'};}
  }
  const tests=results.map(resultTest);
  if(!tests.length)tests.push({name:'Application QA tests',status:'not-run',details:'No test report or authorized test execution was requested.'});
  for(const [i,r] of results.entries()){
    if(tests[i].status==='failed')findings.push(aggregateFinding('QA-RESULT-001','Test result reports a failure',tests[i].details,'failed'));
    else if(tests[i].status==='blocked'||r.counts?.skipped||r.counts?.todo)findings.push(aggregateFinding('QA-RESULT-002','Test result requires coverage or execution review',tests[i].details,'not-verified'));
  }
  for(const check of checks)if(check.outcome!=='passed'){
    findings.push(aggregateFinding('QA-RESULT-003','Coverage threshold requires review',check.metric+' coverage: '+(check.actual??'unknown')+'%; requested minimum '+check.minimum+'%. Outcome: '+check.outcome+'.',check.outcome));
  }
  if(contract.status==='completed'){
    const c=contract.counts;
    if(c.failed||c.notVerified||c.unmapped)findings.push(aggregateFinding('QA-RESULT-004','Requirements traceability requires review','Contract: '+c.total+' requirements; '+c.passed+' passed, '+c.failed+' failed, '+c.notVerified+' not verified, '+c.unmapped+' unmapped.',c.failed?'failed':'not-verified'));
  }
  const requested=results.length>0||coverage.status!=='not-requested'||checks.length>0||contract.status!=='not-requested';
  const reviewRequired=results.some(r=>r.status!=='completed'||!r.counts?.success||!r.counts?.passed||r.counts.skipped||r.counts.todo||r.counts.cancelled)||
    (coverage.status!=='not-requested'&&coverage.status!=='completed')||checks.some(c=>c.outcome!=='passed')||
    (contract.status!=='not-requested'&&(contract.status!=='completed'||!contract.counts.total||contract.counts.failed||contract.counts.unmapped||contract.counts.notVerified));
  // Imported informational coverage with no threshold is an observation, not a passed gate.
  const hasEvaluatedCriterion=results.length>0||checks.length>0||contract.status!=='not-requested';
  const gate=!requested?'not-configured':reviewRequired?'review-required':hasEvaluatedCriterion?'passed':'observed-only';
  const priorities={critical:0,high:1,medium:2,low:3,info:4};
  findings.sort((a,b)=>priorities[a.severity]-priorities[b.severity]||
    (a.location?.path||'').localeCompare(b.location?.path||'')||
    (a.location?.line||0)-(b.location?.line||0)||a.ruleId.localeCompare(b.ruleId));
  findings.forEach((f,i)=>{f.id='CS-'+String(i+1).padStart(3,'0');});
  const bySeverity={critical:0,high:0,medium:0,low:0,info:0},byStatus={confirmed:0,suspected:0,informational:0};
  for(const f of findings){bySeverity[f.severity]++;byStatus[f.status]++;}
  const report={
    schemaVersion:'1.0',engineVersion:'0.4.0',scope:'Explicit local project root; QA heuristics and selected evidence',mode:'audit',
    summary:{total:findings.length,bySeverity,byStatus},findings,tests,
    qa:{structure:staticResult.structure,scan:staticResult.scan,testResults:results,coverage,coverageChecks:checks,requirements:contract,gate},
    limitations:[
      'QA static checks are bounded single-line heuristics for JavaScript/TypeScript and Python. Test-path conventions and framework hints are not proof of test discovery, behavior or complete coverage.',
      'Test and coverage reports may be stale, partial, fabricated or from another revision. Imported case IDs are traceability evidence, not independent proof of a business requirement.',
      'No default coverage target is imposed; coverage counts measure execution, not test correctness. Missing or empty metrics cannot satisfy a requested threshold.',
      'Only explicitly authorized Node test execution runs project code. It is not sandboxed by CodeSentinel and may access files, interact with services or have side effects; use an isolated, network-blocked environment.',
      'The gate evaluates only requested imported/executed test evidence, explicit coverage thresholds and requirement mappings; it is not a release approval, vulnerability severity gate or security certification.'
    ],
    nextSteps:[
      'Inspect QA candidates in context and validate behavior against actual acceptance criteria.',
      'Use isolated positive, negative, boundary, state-transition, error-handling and regression tests for critical behavior.',
      'Review unverified requirement cases, omitted files and coverage thresholds before release decisions.'
    ]
  };
  if(staticResult.scan.truncated)report.limitations.push('Static QA scan reached a configured bound; coverage of the project is incomplete.');
  if(validateReport(report).length)throw new Error('Internal QA report validation failed.');
  return report;
}
const usage='Usage: node qa.mjs <project-root> [--test-report results.json] [--coverage-report coverage.json] [--requirements contract.json] [--min-lines 80] [--min-branches 70]\nOptional authorized execution: --run-node-tests --test-file tests/example.test.mjs (repeat --test-file). JSON only.';
if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href){
  try{
    if(process.argv.length===3&&['--help','-h'].includes(process.argv[2])) console.log(usage);
    else{
      const result=qaProject(parseQAArgs(process.argv.slice(2)));
      console.log(JSON.stringify(result,null,2));
      if(result.qa.gate==='review-required')process.exitCode=2;
    }
  }catch{
    console.error('CodeSentinel QA failed. Check the explicit root and input options. Raw diagnostics withheld.');console.error(usage);process.exitCode=1;
  }
}

