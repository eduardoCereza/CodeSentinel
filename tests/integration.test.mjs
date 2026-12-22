import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {normalizeScannerReport,consolidateFindings,normalizeLocation} from '../codesentinel/scripts/scanner-adapters.mjs';
import {invocation,executeScanner,readReport,MAX_REPORT_BYTES} from '../codesentinel/scripts/scanner-runner.mjs';
import {parseArgs,integrateProject} from '../codesentinel/scripts/integrate.mjs';
import {validateReport} from '../codesentinel/scripts/validate-report.mjs';

function fixture(fn){
  const base=fs.realpathSync(os.tmpdir());
  const root=fs.mkdtempSync(path.join(base,'codesentinel-integration-'));
  try{return fn(root);}
  finally{
    const resolved=fs.realpathSync(root);
    if(path.dirname(resolved)!==base||!path.basename(resolved).startsWith('codesentinel-integration-'))throw new Error('Unsafe fixture cleanup.');
    fs.rmSync(resolved,{recursive:true,force:true});
  }
}
const token='SYNTHETIC_PRIVATE_VALUE_12345';
const cve='CVE-2099-12345', ghsa='GHSA-abcd-efgh-1234';
const semgrep=()=>({results:[{
  check_id:'example.security.synthetic',path:'src/app.js',start:{line:5},
  extra:{severity:'ERROR',message:token,lines:token,metavars:{secret:token},fix:token,metadata:{references:['https://example.invalid/'+token]}}
}],errors:[]});
const gitleaks=()=>[{RuleID:'synthetic-api-token',File:'src/app.js',StartLine:8,Secret:token,Match:token,Email:token,Author:token}];
const trivy=()=>({SchemaVersion:2,Results:[
  {Target:'package-lock.json',Type:'npm',Vulnerabilities:[{VulnerabilityID:cve,PkgName:'synthetic-package',InstalledVersion:'1.0.0',FixedVersion:'1.2.0',Severity:'HIGH',Description:token,PrimaryURL:'https://example.invalid/'+token}]},
  {Target:'compose.yaml',Type:'docker-compose',Misconfigurations:[{ID:'AVD-TEST-0001',Severity:'MEDIUM',CauseMetadata:{StartLine:3},Description:token}]},
  {Target:'src/settings.js',Secrets:[{RuleID:'synthetic-token',Severity:'HIGH',StartLine:2,Match:token,Code:{Lines:[{Content:token}]}}]}
]});
const osv=()=>({results:[{source:{path:'package-lock.json',type:'lockfile'},packages:[{
  package:{name:'synthetic-package',version:'1.0.0',ecosystem:'npm'},
  vulnerabilities:[{id:ghsa,aliases:[cve],database_specific:{severity:'HIGH'},details:token}],
  groups:[{ids:[ghsa,cve]}]
}]}]});

test('four official-style JSON shapes normalize without emitting sensitive free text',()=>fixture(root=>{
  const reports={semgrep:semgrep(),gitleaks:gitleaks(),trivy:trivy(),osv:osv()};
  const expected={semgrep:1,gitleaks:1,trivy:3,osv:1};
  for(const [tool,raw] of Object.entries(reports)){
    const result=normalizeScannerReport(tool,raw,{root});
    assert.equal(result.meta.status,'completed');
    assert.equal(result.findings.length,expected[tool]);
    for(const f of result.findings){
      assert.equal(f.status,'suspected');
      assert.equal(f.sources[0].tool,tool);
      assert.equal(f.sources[0].mode,'imported');
    }
    assert(!JSON.stringify(result).includes(token));
    assert(!JSON.stringify(result).includes('example.invalid'));
  }
}));

test('dependency alias consolidation preserves tool provenance without merging unrelated versions or ecosystems',()=>fixture(root=>{
  const a=normalizeScannerReport('trivy',trivy(),{root}).findings;
  const b=normalizeScannerReport('osv',osv(),{root}).findings;
  const result=consolidateFindings([...a,...b]);
  assert.equal(result.mergedRecords,1);
  const dependency=result.findings.find(f=>f.kind==='dependency');
  assert.equal(dependency.correlatedRecords,2);
  assert.deepEqual(new Set(dependency.sources.map(s=>s.tool)),new Set(['trivy','osv']));
  assert.deepEqual(dependency.advisoryIds,[cve,ghsa.toUpperCase()].sort());
  assert.deepEqual(dependency.fixedVersions,['1.2.0']);
  const other={...b[0],package:{...b[0].package,version:'2.0.0'}};
  const otherManifest={...b[0],location:{path:'other/package-lock.json',line:null}};
  const otherEco={...b[0],package:{...b[0].package,ecosystem:'pypi'}};
  assert.equal(consolidateFindings([a[0],other,otherManifest,otherEco]).mergedRecords,0);
  assert.equal(consolidateFindings([a[2],a[2]]).mergedRecords,0);
}));

test('unknown OSV severity is disclosed rather than fabricated and unknown package version prevents a finding',()=>fixture(root=>{
  const raw=osv();delete raw.results[0].packages[0].vulnerabilities[0].database_specific;
  raw.results[0].packages[0].vulnerabilities[0].severity=[{type:'CVSS_V3',score:'vector-not-calculated'}];
  const result=normalizeScannerReport('osv',raw,{root});
  assert.equal(result.findings[0].severityUnspecified,true);
  assert.equal(result.findings[0].sources[0].reportedSeverity,'UNSPECIFIED');
  delete raw.results[0].packages[0].package.version;
  const invalid=normalizeScannerReport('osv',raw,{root});
  assert.equal(invalid.meta.status,'partial');assert.equal(invalid.findings.length,0);
}));

test('bad or out-of-root paths, malformed records and scanner errors are not presented as clean results',()=>fixture(root=>{
  assert.equal(normalizeLocation('../outside.js',root,2),null);
  assert.equal(normalizeLocation(path.join(path.dirname(root),'outside.js'),root,2),null);
  assert.equal(normalizeLocation(path.join(root,'src','ok.js'),root,2)?.path,'src/ok.js');
  const raw=semgrep();raw.errors=[{message:token}];raw.results[0].path='../outside.js';
  raw.results.push(null);
  const result=normalizeScannerReport('semgrep',raw,{root});
  assert.equal(result.meta.status,'partial');
  assert.equal(result.meta.malformedRows,1);
  assert.equal(result.meta.omittedLocations,1);
  assert.equal(result.findings[0].location,null);
  assert(!JSON.stringify(result).includes(token));
  assert(!JSON.stringify(result).includes('outside.js'));
  assert.equal(normalizeScannerReport('trivy',{}, {root}).meta.status,'invalid');
  assert.equal(normalizeScannerReport('gitleaks',{findings:[]},{root}).meta.status,'invalid');
}));

test('known secret values are suppressed even when repeated in location or identifier metadata',()=>fixture(root=>{
  const raw=gitleaks();raw[0].File='src/'+token+'.js';
  const result=normalizeScannerReport('gitleaks',raw,{root});
  assert.equal(result.findings[0].location,null);
  assert(!JSON.stringify(result).includes(token));
  raw[0].RuleID=token;
  assert.equal(normalizeScannerReport('gitleaks',raw,{root}).findings.length,0);
}));

test('empty valid reports and finding limits are distinguished from incomplete and unrequested scans',()=>fixture(root=>{
  assert.equal(normalizeScannerReport('semgrep',{results:[],errors:[]},{root}).meta.status,'completed');
  assert.equal(normalizeScannerReport('trivy',{Results:[]},{root}).meta.status,'completed');
  assert.equal(normalizeScannerReport('osv',{results:[]},{root}).meta.status,'completed');
  assert.equal(normalizeScannerReport('gitleaks',[],{root}).meta.status,'completed');
  const result=normalizeScannerReport('gitleaks',[...gitleaks(),...gitleaks()],{root,maxFindings:1});
  assert.equal(result.meta.status,'partial');assert.equal(result.meta.truncated,true);
}));

test('explicit passing or exempted misconfiguration records are not treated as failing checks',()=>fixture(root=>{
  const raw=trivy();
  raw.Results[1].Misconfigurations.push({ID:'AVD-TEST-PASS',Severity:'HIGH',Status:'PASS'},{ID:'AVD-TEST-EXCEPTION',Severity:'HIGH',Status:'EXCEPTION'});
  const result=normalizeScannerReport('trivy',raw,{root});
  assert.equal(result.findings.length,3);
  assert.equal(result.meta.skippedFindings,2);
}));

test('report import bounds oversized input and never emits parser diagnostics in combined report',()=>fixture(root=>{
  const file=path.join(root,'oversized.json');
  fs.closeSync(fs.openSync(file,'w'));
  fs.truncateSync(file,MAX_REPORT_BYTES+1);
  assert.throws(()=>readReport(file),/size/);
  const bad=path.join(root,'invalid.json');fs.writeFileSync(bad,token);
  const result=integrateProject({root,reports:{gitleaks:bad}});
  assert.equal(result.integrations.find(i=>i.tool==='gitleaks').status,'failed');
  assert.deepEqual(validateReport(result),[]);
  assert(!JSON.stringify(result).includes(token));
}));

test('integration creates a unified schema-valid report including builtin, provenance, coverage and unavailable tools',()=>fixture(root=>{
  fs.writeFileSync(path.join(root,'app.js'),"process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';");
  const data={semgrep:semgrep(),gitleaks:gitleaks(),trivy:trivy(),osv:osv()};
  const options={root,reports:{semgrep:'semgrep',gitleaks:'gitleaks',trivy:'trivy',osv:'osv'}};
  const result=integrateProject(options,{read:name=>data[name]});
  assert.equal(result.engineVersion,'0.3.0');
  assert.deepEqual(validateReport(result),[]);
  assert.equal(result.summary.rawCandidates,7);
  assert.equal(result.summary.total,6);
  assert.equal(result.summary.mergedRecords,1);
  assert.equal(result.summary.byStatus.confirmed,0);
  assert(result.findings.some(f=>f.sources.some(s=>s.tool==='codesentinel')));
  assert(result.integrations.every(i=>i.status==='completed'));
  assert(!JSON.stringify(result).includes(token));
  const missing=integrateProject({root,reports:{semgrep:'missing'}},{read:()=>{throw new Error(token);}});
  assert.equal(missing.integrations[0].status,'failed');
  assert.equal(missing.integrations[1].status,'not-requested');
  assert(!JSON.stringify(missing).includes(token));
}));

test('argument validation requires execution opt-in, trusted explicit binaries and local Semgrep config',()=>fixture(root=>{
  assert.throws(()=>parseArgs([root,'--semgrep-bin',process.execPath]),/explicit --run/);
  assert.throws(()=>parseArgs([root,'--run']),/trusted scanner/);
  assert.throws(()=>parseArgs([root,'--run','--semgrep-bin',process.execPath]),/local rules/);
  assert.throws(()=>parseArgs([root,'--run','--trivy-bin',process.execPath,'--trivy-report','x.json']),/either/);
  assert.throws(()=>parseArgs([root,'--unknown','value']),/Unknown/);
  assert.throws(()=>invocation('gitleaks',root,'gitleaks'),/absolute/);
  assert.equal(parseArgs([root,'--osv-report','report.json']).reports.osv,'report.json');
}));

test('scanner invocation constructs explicit no-shell offline arguments and classifies simulated outcomes',()=>fixture(root=>{
  const config=path.join(root,'rules.yml');fs.writeFileSync(config,'rules: []');
  for(const tool of ['semgrep','gitleaks','trivy','osv']){
    const cmd=invocation(tool,root,process.execPath,config);
    assert(cmd.args.includes(root));
    if(tool==='semgrep'){assert(cmd.args.includes('--metrics=off'));assert(cmd.args.includes('--disable-version-check'));assert(cmd.args.includes(config));}
    if(tool==='gitleaks'){assert(cmd.args.includes('--redact=100'));assert(cmd.args.includes('--exit-code=42'));}
    if(tool==='trivy'){assert(cmd.args.includes('--offline-scan'));assert(cmd.args.includes('--skip-db-update'));}
    if(tool==='osv')assert(cmd.args.includes('--offline'));
  }
  const simulated=executeScanner('gitleaks',root,process.execPath,null,{spawn:(exe,args,opts)=>{
    assert.equal(opts.shell,false);assert.equal(opts.timeout,120000);
    assert.equal(opts.maxBuffer,MAX_REPORT_BYTES);
    assert(args.includes('--redact=100'));
    return {status:42,stdout:Buffer.from(JSON.stringify(gitleaks())),stderr:Buffer.from(token)};
  }});
  assert.equal(simulated.status,'completed');
  assert.equal(simulated.exitCode,42);
  assert(!Object.hasOwn(simulated,'stderr'));
  const other=executeScanner('trivy',root,process.execPath,null,{spawn:()=>({status:7,stdout:Buffer.from(JSON.stringify(trivy()))})});
  assert.equal(other.status,'partial');
  const failed=executeScanner('osv',root,process.execPath,null,{spawn:()=>({error:new Error(token),status:null})});
  assert.equal(failed.status,'failed');assert(!JSON.stringify(failed).includes(token));
}));

test('CLI imports actual JSON files, reports partial failures via code 2, and does not invoke scanners by default',()=>fixture(root=>fixture(output=>{
  const script=fileURLToPath(new URL('../codesentinel/scripts/integrate.mjs',import.meta.url));
  const file=path.join(output,'gitleaks.json');fs.writeFileSync(file,JSON.stringify(gitleaks()));
  const valid=spawnSync(process.execPath,[script,root,'--gitleaks-report',file],{encoding:'utf8'});
  assert.equal(valid.status,0,valid.stderr);
  const result=JSON.parse(valid.stdout);
  assert.equal(result.integrations[1].status,'completed');
  assert.equal(result.summary.total,1);
  assert(!valid.stdout.includes(token));assert(!valid.stderr.includes(token));
  const failed=spawnSync(process.execPath,[script,root,'--gitleaks-report',path.join(output,'missing.json')],{encoding:'utf8'});
  assert.equal(failed.status,2);
  assert.equal(JSON.parse(failed.stdout).integrations[1].status,'failed');
  const forbidden=spawnSync(process.execPath,[script,root,'--gitleaks-bin',process.execPath],{encoding:'utf8'});
  assert.equal(forbidden.status,1);assert.equal(forbidden.stdout,'');
})));

