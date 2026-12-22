#!/usr/bin/env node
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {rules} from './audit-rules.mjs';
import {normalizeLimits,visitProject} from './audit-files.mjs';
import {validateReport} from './validate-report.mjs';

const ranks={critical:0,high:1,medium:2,low:3,info:4};
const confidenceRank={high:0,medium:1,low:2};
const cmp=(a,b)=>a<b?-1:a>b?1:0;

// Skip standalone comments and common multiline block comments. This is not
// a parser: strings, inline comments, aliases and multiline syntax need review.
function* candidateLines(text,language,limits,stats) {
  let inBlock=false;
  const lines=text.split(/\r\n|\n|\r/);
  for(let i=0;i<lines.length;i++) {
    const raw=lines[i];
    if(raw.length>limits.maxLineChars) {stats.omitted.longLines++;continue;}
    let line=raw.trimStart();
    if(language==='javascript'){
      if(inBlock){
        const end=line.indexOf('*/');
        if(end<0) continue;
        line=line.slice(end+2).trimStart();
        inBlock=false;
      }
      while(line.startsWith('/*')){
        const end=line.indexOf('*/',2);
        if(end<0){inBlock=true;line='';break;}
        line=line.slice(end+2).trimStart();
      }
      if(line.startsWith('//')) continue;
    } else if(line.startsWith('#')) continue;
    if(line.trim()) yield {line,number:i+1};
  }
}

function makeFinding(rule,file,line) {
  const context=/(?:^|\/)(?:tests?|__tests__|specs?|fixtures?|examples?)(?:\/|$)|(?:^|\/)(?:test_|spec_)|[._-](?:test|spec)\.[^.]+$/i.test(file) ? 'test-or-example-path' : 'unclassified';
  return {
    ruleId:rule.id,
    title:rule.title,domain:rule.domain,severity:rule.severity,
    confidence:rule.confidence,status:rule.status,priority:rule.priority,
    location:{path:file,line},context,
    evidence:file+':'+line+' — '+rule.observation+' No source snippet included.'+(context==='test-or-example-path'?' Path suggests a test or example; distinguish deliberate fixtures from deployed behavior.':''),
    impact:rule.impact,recommendation:rule.recommendation,
    verification:'Proposed, not executed: '+rule.verification,
    references:[...rule.references]
  };
}

export function auditProject(root,options={}) {
  const limits=normalizeLimits(options);
  const findings=[];
  const stats=visitProject(root,limits,(file,meta)=>{
    const applicable=rules.filter(rule=>rule.languages.includes(file.language));
    for(const candidate of candidateLines(file.text,file.language,limits,meta)) {
      for(const rule of applicable) {
        if(!rule.match(candidate.line,file.path)) continue;
        if(findings.length>=limits.maxFindings) return false;
        findings.push(makeFinding(rule,file.path,candidate.number));
      }
    }
    return true;
  });
  findings.sort((a,b)=>ranks[a.severity]-ranks[b.severity] ||
    confidenceRank[a.confidence]-confidenceRank[b.confidence] ||
    cmp(a.location.path,b.location.path) || a.location.line-b.location.line ||
    cmp(a.ruleId,b.ruleId));
  findings.forEach((f,i)=>{f.id='CS-'+String(i+1).padStart(3,'0');});
  const bySeverity={critical:0,high:0,medium:0,low:0,info:0};
  const byStatus={confirmed:0,suspected:0,informational:0};
  for(const f of findings){bySeverity[f.severity]++;byStatus[f.status]++;}
  const limitations=[
    'Rule-based, single-line static heuristics; findings require contextual review and are not confirmed vulnerabilities.',
    'No AST/data-flow analysis, dependency-advisory lookup, network access, runtime tests, or project execution was performed.',
    'Excluded or unsupported files (including secret-named files, generated artifacts, lockfiles and symbolic links) were not reviewed.',
    'Line and file limits may leave parts of otherwise eligible files unreviewed; comments, strings and framework variations can cause false positives or negatives.'
  ];
  if(stats.truncated) limitations.push('Scan reached a configured bound before visiting all eligible content; coverage is incomplete.');
  if(stats.omitted.longLines||stats.omitted.oversized||stats.omitted.unreadable||stats.omitted.nonText||stats.omitted.changed) {
    limitations.push('Some eligible content could not be processed; consult scan.omitted counts.');
  }
  const report={
    schemaVersion:'1.0',engineVersion:'0.2.0',scope:'Explicit local project root (relative paths)',mode:'audit',
    summary:{total:findings.length,bySeverity,byStatus},
    scan:{...stats,rulesAvailable:rules.length,limits},
    findings,
    tests:[{name:'Application runtime and regression tests',status:'not-run',details:'The static engine never executes the audited project.'}],
    limitations,
    nextSteps:[
      findings.length?'Review each candidate in context and distinguish genuine defects from false positives.':'Continue contextual review; zero rule matches does not establish software security.',
      'Prioritize relevant higher-impact candidates and plan isolated regression tests.'
    ]
  };
  const errors=validateReport(report);
  if(errors.length) throw new Error('Internal report structure failed validation.');
  return report;
}

function usage() {
  return 'Usage: node audit.mjs <project-root>\\nOutputs JSON to stdout; findings do not affect exit status.\\nNo network, project execution or file writes.';
}

if(process.argv[1] && import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href){
  try{
    if(process.argv.length===3 && ['--help','-h'].includes(process.argv[2])){
      console.log(usage().replace(/\\n/g,'\n'));
    }else{
      if(process.argv.length!==3) throw new Error('An explicit project root is required.');
      console.log(JSON.stringify(auditProject(process.argv[2]),null,2));
    }
  }catch{
    console.error('CodeSentinel could not complete the audit. Verify the explicit project directory and access permissions.');
    console.error(usage().replace(/\\n/g,'\n'));
    process.exitCode=1;
  }
}

