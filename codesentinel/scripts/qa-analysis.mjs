// Bounded QA heuristics. No source snippets or source values are emitted.
import {normalizeLimits,visitProject} from './audit-files.mjs';
import {matchesCodePattern} from './lexical-guard.mjs';

const codeLanguages=new Set(['javascript','python']);
const cmp=(a,b)=>a<b?-1:a>b?1:0;
const rank={critical:0,high:1,medium:2,low:3,info:4};

export function testPath(file){
  const lower=file.toLowerCase();
  if(/(?:^|\/)(?:fixtures?|examples?|mocks?|__mocks__)(?:\/|$)/.test(lower))return false;
  const name=lower.split('/').pop();
  if(/^(?:conftest|setup|helpers?|utils?|test-utils|test_setup)\.(?:py|[cm]?[jt]sx?)$/.test(name))return false;
  return /(?:^|\/)(?:tests?|__tests__|specs?|e2e)(?:\/|$)/.test(lower)||
    /^(?:test_|spec_)/.test(name)||/[._-](?:test|spec)\.[^.]+$/.test(name);
}
function productionPath(file){
  const lower=file.toLowerCase(),name=lower.split('/').pop();
  return !testPath(file)&&!/(?:^|\/)(?:tests?|__tests__|specs?|e2e|fixtures?|examples?|mocks?|__mocks__)(?:\/|$)/.test(lower)&&
    !/(?:^|[.-])config\.[^.]+$/.test(name)&&!/\.(?:d\.ts|d\.mts|d\.cts)$/.test(name)&&!/^conftest\.py$/.test(name);
}

const rules=[
  {id:'QA-TEST-001',language:'javascript',context:'test',pattern:/\b(?:test|it|describe)\s*\.\s*only\s*\(/,
    title:'Focused test declaration',severity:'medium',status:'suspected',confidence:'medium',priority:'P2',
    impact:'Depending on the framework and invocation, focused tests may exclude otherwise intended tests.',
    recommendation:'Remove accidental focus markers and run the intended full suite.',verification:'Verify all intended tests are discovered and executed.'},
  {id:'QA-TEST-002',language:'javascript',context:'test',pattern:/\b(?:test|it|describe)\s*\.\s*(?:skip|todo)\s*\(|\b(?:xit|xtest|xdescribe)\s*\(/,
    title:'Skipped or pending test declaration',severity:'info',status:'informational',confidence:'medium',priority:'P3',
    impact:'Some scenarios may be intentionally excluded or not yet implemented.',
    recommendation:'Review the reason, owner and acceptance criteria of the pending scenario.',verification:'Check the test report and enable the test when applicable.'},
  {id:'QA-TEST-003',language:'python',context:'test',pattern:/^\s*@(?:pytest\.mark\.(?:skip|skipif|xfail)|unittest\.(?:skip|skipIf|skipUnless|expectedFailure))\b/,
    title:'Python skip or expected-failure marker',severity:'info',status:'informational',confidence:'medium',priority:'P3',
    impact:'A scenario may be skipped conditionally or expected to fail; this is not itself a defect.',
    recommendation:'Verify the rationale and whether the expected behavior is still applicable.',verification:'Inspect the test outcome under its intended configuration.'},
  {id:'QA-TEST-004',language:'javascript',context:'test',pattern:/\b(?:assert\s*\(\s*true\s*\)|expect\s*\(\s*true\s*\)\s*\.\s*toBe\s*\(\s*true\s*\))/,
    title:'Trivial assertion candidate',severity:'info',status:'informational',confidence:'low',priority:'P3',
    impact:'An assertion that does not exercise application behavior may provide limited regression protection.',
    recommendation:'Inspect the whole test and add assertions against observable application behavior if needed.',verification:'Verify the test fails when the intended behavior is deliberately changed in a synthetic fixture.'},
  {id:'QA-CODE-001',language:'javascript',context:'source',pattern:/\bcatch\s*(?:\([^)]*\))?\s*\{\s*\}/,
    title:'Empty catch block candidate',severity:'medium',status:'suspected',confidence:'low',priority:'P2',
    impact:'An exception may be silently ignored, potentially hiding a failed operation.',
    recommendation:'Check whether ignoring the exception is intentional; otherwise handle or propagate it with safe diagnostics.',verification:'Exercise a controlled failure path and assert the intended result.'},
  {id:'QA-CODE-002',language:'javascript',context:'source',pattern:/\.\s*forEach\s*\(\s*async\b/,
    title:'Async callback used with forEach',severity:'medium',status:'suspected',confidence:'low',priority:'P2',
    impact:'The caller may continue before asynchronous callbacks complete if completion is required by the business logic.',
    recommendation:'Inspect required ordering and completion; use awaited iteration or an explicitly awaited collection of promises if appropriate.',verification:'Test ordering, error propagation and completion with controlled promises.'},
  {id:'QA-CODE-003',language:'python',context:'source',pattern:/^\s*(?:async\s+)?def\s+\w+\s*\([^#\r\n]*\b\w+\s*=\s*(?:\[\s*\]|\{\s*\})/,
    title:'Mutable Python default argument candidate',severity:'medium',status:'suspected',confidence:'medium',priority:'P2',
    impact:'Repeated calls may unexpectedly share mutable state if the default is mutated.',
    recommendation:'Review state lifetime and use a per-call initialization when shared state is unintended.',verification:'Call the function repeatedly with isolated inputs and assert independence.'},
  {id:'QA-CODE-004',language:'python',context:'source',pattern:/^\s*except(?:\s+[^:#]+)?\s*:\s*pass\b/,
    title:'Exception ignored with pass',severity:'medium',status:'suspected',confidence:'low',priority:'P2',
    impact:'A failure may be swallowed without the caller or operator knowing.',
    recommendation:'Verify intended exception handling and add propagation, recovery or safe logging if appropriate.',verification:'Simulate the exception and assert the documented result.'}
];
function finding(rule,file,line){
  return {ruleId:rule.id,domain:'quality-assurance',title:rule.title,severity:rule.severity,status:rule.status,confidence:rule.confidence,priority:rule.priority,
    location:{path:file,line},context:rule.context==='test'?'test-or-example-path':'unclassified',
    evidence:file+':'+line+' — '+rule.title+'. Source snippet withheld; verify the surrounding code.',
    impact:rule.impact,recommendation:rule.recommendation,verification:'Proposed, not executed: '+rule.verification,references:[],
    sources:[{tool:'codesentinel-qa',mode:'builtin',ruleId:rule.id,reportedSeverity:rule.severity.toUpperCase()}]};
}
function coverageGap(language){
  return {ruleId:'QA-COVERAGE-001',domain:'quality-assurance',title:'No conventional test file observed for '+language,severity:'info',status:'informational',confidence:'low',priority:'P3',
    location:null,evidence:'The bounded scan observed '+language+' source candidates but no matching conventional test files. Other-language, external, or nonconventional tests may exist.',
    impact:'Critical paths may lack visible regression evidence; the absence of conventional paths does not prove missing tests.',
    recommendation:'Locate the actual testing strategy and map critical behavior to test cases.',
    verification:'Proposed, not executed: review test discovery and existing functional, negative and boundary scenarios.',references:[],
    sources:[{tool:'codesentinel-qa',mode:'builtin',ruleId:'QA-COVERAGE-001',reportedSeverity:'INFO'}]};
}
export function inspectQA(root,opts={}){
  const limits=normalizeLimits(opts),findings=[];
  const structure={javascript:{sourceCandidates:0,testCandidates:0},python:{sourceCandidates:0,testCandidates:0},frameworkHints:[],invalidPackageManifests:0};
  const hints=new Set();
  const stats=visitProject(root,limits,(file,meta)=>{
    const test=testPath(file.path),source=productionPath(file.path);
    if(file.path.split('/').pop()==='package.json'){
      try{
        const manifest=JSON.parse(file.text);
        if(manifest===null||typeof manifest!=='object'||Array.isArray(manifest))throw new Error('Manifest must be an object.');
        for(const name of ['jest','vitest','mocha','@playwright/test','cypress','ava','tap','jasmine']){
          if([manifest?.dependencies,manifest?.devDependencies,manifest?.optionalDependencies].some(d=>d&&Object.hasOwn(d,name)))hints.add(name);
        }
        if(typeof manifest?.scripts?.test==='string')hints.add('npm-test-script-present');
      }catch{
        structure.invalidPackageManifests++;
        if(findings.length>=limits.maxFindings)return false;
        findings.push({ruleId:'QA-MANIFEST-001',title:'Package manifest could not be parsed as a JSON object',domain:'quality-assurance',severity:'medium',status:'suspected',confidence:'high',priority:'P2',location:{path:file.path,line:null},context:'unclassified',evidence:file.path+' — JSON object parsing failed. Raw content and parser diagnostics withheld.',impact:'An invalid package manifest may prevent package-manager operations or hide framework/test configuration from the inventory.',recommendation:'Verify and repair the manifest syntax and structure, then rerun the intended package-manager validation.',verification:'Proposed, not executed: validate the repaired manifest with the intended toolchain.',references:[],sources:[{tool:'codesentinel-qa',mode:'builtin',ruleId:'QA-MANIFEST-001',reportedSeverity:'MEDIUM'}]});
      }
    }
    if(file.path.split('/').pop()==='pyproject.toml'&&/^\s*\[tool\.pytest(?:\.ini_options)?\]/m.test(file.text))hints.add('pytest-config-present');
    if(!codeLanguages.has(file.language))return true;
    if(test)structure[file.language].testCandidates++;
    else if(source)structure[file.language].sourceCandidates++;
    const applicable=rules.filter(r=>r.language===file.language&&((test&&r.context==='test')||(source&&r.context==='source')));
    let block=false;
    for(const [i,raw] of file.text.split(/\r\n|\n|\r/).entries()){
      if(raw.length>limits.maxLineChars){meta.omitted.longLines++;continue;}
      let line=raw.trimStart();
      if(file.language==='javascript'){
        if(block){const end=line.indexOf('*/');if(end<0)continue;line=line.slice(end+2).trimStart();block=false;}
        while(line.startsWith('/*')){const end=line.indexOf('*/',2);if(end<0){block=true;line='';break;}line=line.slice(end+2).trimStart();}
        if(line.startsWith('//'))continue;
      }else if(line.startsWith('#'))continue;
      if(test&&file.language==='javascript'&&/\b(?:node:test|require\s*\(\s*['"]node:test)/.test(line))hints.add('node:test');
      if(test&&file.language==='python'&&/^\s*(?:import\s+pytest\b|from\s+pytest\b)/.test(line))hints.add('pytest');
      for(const rule of applicable){
        if(!matchesCodePattern(line,rule.pattern))continue;
        if(findings.length>=limits.maxFindings)return false;
        findings.push(finding(rule,file.path,i+1));
      }
    }
    return true;
  });
  structure.frameworkHints=[...hints].sort();
  for(const language of codeLanguages){
    if(structure[language].sourceCandidates>0&&structure[language].testCandidates===0){
      if(findings.length>=limits.maxFindings){stats.truncated=true;break;}
      findings.push(coverageGap(language));
    }
  }
  findings.sort((a,b)=>rank[a.severity]-rank[b.severity]||cmp(a.location?.path||'',b.location?.path||'')||(a.location?.line||0)-(b.location?.line||0)||cmp(a.ruleId,b.ruleId));
  return {structure,scan:stats,findings};
}

