#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {auditProject} from './audit.mjs';
import {scannerNames,normalizeScannerReport,consolidateFindings,severityRank} from './scanner-adapters.mjs';
import {readReport,executeScanner} from './scanner-runner.mjs';
import {validateReport} from './validate-report.mjs';
import {parseQAArgs,qaProject} from './qa.mjs';

const cmp=(a,b)=>a<b?-1:a>b?1:0;
const flags={
  '--semgrep-report':['reports','semgrep'],'--gitleaks-report':['reports','gitleaks'],
  '--trivy-report':['reports','trivy'],'--osv-report':['reports','osv'],
  '--semgrep-bin':['binaries','semgrep'],'--gitleaks-bin':['binaries','gitleaks'],
  '--trivy-bin':['binaries','trivy'],'--osv-bin':['binaries','osv']
};
export function parseArgs(argv){
  if(!argv.length||argv[0].startsWith('-')) throw new Error('Explicit project root required.');
  const options={root:argv[0],reports:{},binaries:{},run:false};
  const qaArgs=[argv[0]];let requestQA=false,seenQAFlag=false;
  for(let i=1;i<argv.length;i++){
    const flag=argv[i];
    if(flag==='--qa'){if(seenQAFlag)throw new Error('Duplicate --qa.');seenQAFlag=true;requestQA=true;continue;}
    if(flag.startsWith('--qa-')){
      requestQA=true;
      qaArgs.push('--'+flag.slice(5));
      if(flag!=='--qa-run-node-tests'){
        if(!argv[i+1]||argv[i+1].startsWith('--'))throw new Error('Incomplete QA option.');
        qaArgs.push(argv[++i]);
      }
      continue;
    }
    if(flag==='--run'){if(options.run)throw new Error('Duplicate --run.');options.run=true;continue;}
    if(flag==='--semgrep-config'){
      if(options.semgrepConfig||!argv[i+1]||argv[i+1].startsWith('--'))throw new Error('Invalid Semgrep configuration argument.');
      options.semgrepConfig=argv[++i];continue;
    }
    if(!Object.hasOwn(flags,flag)||!argv[i+1]||argv[i+1].startsWith('--'))throw new Error('Unknown or incomplete option.');
    const [group,tool]=flags[flag];
    if(Object.hasOwn(options[group],tool)) throw new Error('Duplicate scanner option.');
    options[group][tool]=argv[++i];
  }
  for(const tool of scannerNames)if(options.reports[tool]&&options.binaries[tool])throw new Error('Choose either an import or execution per scanner.');
  if(Object.keys(options.binaries).length&&!options.run)throw new Error('Scanner execution requires explicit --run.');
  if(options.run&&!Object.keys(options.binaries).length)throw new Error('Provide an explicit trusted scanner binary.');
  if(!!options.semgrepConfig!==!!options.binaries.semgrep)throw new Error('Semgrep execution requires reviewed local rules.');
  if(requestQA)options.qa=parseQAArgs(qaArgs);
  return options;
}

export function integrateProject(options,{read=readReport,execute=executeScanner,quality=qaProject}={}){
  const root=fs.realpathSync(options.root);
  if(!fs.statSync(root).isDirectory())throw new Error('Project root must be a directory.');
  const reports=options.reports||{},binaries=options.binaries||{};
  if(Object.keys(binaries).length&&!options.run)throw new Error('Execution was not explicitly requested.');
  const base=auditProject(root);
  const all=base.findings.map(f=>({...f,sources:[{tool:'codesentinel',mode:'builtin',ruleId:f.ruleId,reportedSeverity:f.severity.toUpperCase()}]}));
  const integrations=[];
  for(const tool of scannerNames){
    if(reports[tool]&&binaries[tool])throw new Error('Conflicting scanner inputs.');
    if(!reports[tool]&&!binaries[tool]){integrations.push({tool,status:'not-requested',normalized:0});continue;}
    let raw,execution=null;
    const mode=reports[tool]?'imported':'executed';
    if(reports[tool]){
      try{raw=read(reports[tool]);}catch{integrations.push({tool,mode,status:'failed',reason:'unreadable-malformed-or-oversized-report',normalized:0});continue;}
    }else{
      execution=execute(tool,root,binaries[tool],options.semgrepConfig);
      if(execution.raw===null){integrations.push({tool,mode,status:execution.status,reason:execution.reason,exitCode:execution.exitCode,normalized:0});continue;}
      raw=execution.raw;
    }
    const result=normalizeScannerReport(tool,raw,{root,mode});
    const meta={...result.meta};
    if(execution){
      meta.exitCode=execution.exitCode;
      if(execution.status==='partial'&&meta.status!=='invalid'){meta.status='partial';meta.reason=execution.reason;}
      if(execution.exitCode!==0&&result.findings.length===0&&meta.status!=='invalid'){meta.status='partial';meta.reason='nonzero-exit-with-no-normalized-findings';}
    }
    integrations.push(meta);
    all.push(...result.findings);
  }
  const qa=options.qa?quality({...options.qa,root}):null;
  if(qa)all.push(...qa.findings);
  const consolidated=consolidateFindings(all);
  const findings=consolidated.findings;
  findings.sort((a,b)=>severityRank[a.severity]-severityRank[b.severity]||
    cmp(a.location?.path||'',b.location?.path||'')||
    (a.location?.line||0)-(b.location?.line||0)||
    cmp(a.sources?.[0]?.ruleId||'',b.sources?.[0]?.ruleId||''));
  findings.forEach((f,i)=>{f.id='CS-'+String(i+1).padStart(3,'0');});
  const bySeverity={critical:0,high:0,medium:0,low:0,info:0};
  const byStatus={confirmed:0,suspected:0,informational:0};
  for(const f of findings){bySeverity[f.severity]++;byStatus[f.status]++;}
  const report={...base,engineVersion:qa?'0.4.0':'0.3.0',findings,
    summary:{total:findings.length,bySeverity,byStatus,rawCandidates:all.length,mergedRecords:consolidated.mergedRecords},
    integrations,
    limitations:[...base.limitations,
      'External reports are untrusted observations, possibly stale or incomplete. This integration does not independently verify vulnerability claims, advisory scope or original scanner settings.',
      'The built-in engine never executes project code; optional third-party execution uses offline flags but is not a security sandbox. Run trusted binaries and reviewed configurations in an isolated environment.',
      'Imported free-text, code snippets, secret values, user identities and arbitrary links are intentionally omitted; sanitized paths, identifiers and package coordinates may still be sensitive.',
      'Only dependency candidates with matching manifest, ecosystem, package, version and intersecting advisory IDs are correlated; other findings are not automatically merged.'
    ],
    nextSteps:[...base.nextSteps,'Review integration status for unavailable, partial, invalid or unrequested scanners before drawing conclusions.']
  };
  // The built-in limitations mention no dependency lookup / runtime tests for
  // its own component. Clarify it rather than asserting external tools did not scan.
  report.limitations[1]='The built-in heuristic component performs no AST/data-flow analysis, dependency-advisory lookup, network access, runtime tests or project execution.';
  if(integrations.some(i=>!['completed','not-requested'].includes(i.status)))report.limitations.push('At least one requested external scanner/import did not produce a fully accepted report.');
  if(qa){
    report.qa=qa.qa;
    report.tests=[...base.tests.map(t=>({...t,name:'Security runtime and regression tests'})),...qa.tests];
    report.limitations.push(...qa.limitations);
    report.nextSteps.push(...qa.nextSteps);
  }
  if(validateReport(report).length) throw new Error('Internal integration report validation failed.');
  return report;
}

const usage='Usage: node integrate.mjs <project-root> [--semgrep-report report.json] [--gitleaks-report report.json] [--trivy-report report.json] [--osv-report report.json]\nOptional QA: --qa [--qa-test-report result.json] [--qa-coverage-report coverage.json] [--qa-min-lines 80] [--qa-requirements contract.json].\nOptional authorized scanner or QA execution requires explicit --run or --qa-run-node-tests and selected trusted inputs. No installation or automatic downloads; JSON to stdout.';
if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href){
  try{
    if(process.argv.length===3&&['--help','-h'].includes(process.argv[2]))console.log(usage);
    else{
      const result=integrateProject(parseArgs(process.argv.slice(2)));
      console.log(JSON.stringify(result,null,2));
      if(result.integrations.some(i=>!['completed','not-requested'].includes(i.status))||result.qa?.gate==='review-required')process.exitCode=2;
    }
  }catch{
    console.error('CodeSentinel integration failed. Check root, permitted inputs and required flags. Raw diagnostic content withheld.');
    console.error(usage);process.exitCode=1;
  }
}

