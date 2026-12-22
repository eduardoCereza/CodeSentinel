import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {fileURLToPath} from 'node:url';
import {auditProject} from '../codesentinel/scripts/audit.mjs';
import {rules} from '../codesentinel/scripts/audit-rules.mjs';
import {validateReport} from '../codesentinel/scripts/validate-report.mjs';

function fixture(fn) {
  const base=fs.realpathSync(os.tmpdir());
  const root=fs.mkdtempSync(path.join(base,'codesentinel-phase2-'));
  const write=(relative,content)=>{
    const target=path.join(root,relative);
    fs.mkdirSync(path.dirname(target),{recursive:true});
    fs.writeFileSync(target,content);
  };
  try{return fn(root,write);}
  finally{
    const resolved=fs.realpathSync(root);
    if(path.dirname(resolved)!==base || !path.basename(resolved).startsWith('codesentinel-phase2-')) throw new Error('Unsafe fixture cleanup path.');
    fs.rmSync(resolved,{recursive:true,force:true});
  }
}
const ids=report=>report.findings.map(f=>f.ruleId);
const tick=String.fromCharCode(96);
const positiveJS=[
  "process.env.NODE_TLS_REJECT_UNAUTHORIZED = '0';",
  'const tlsOptions = { rejectUnauthorized: false };',
  'const apiKey = "synthetic-credential-12345";',
  'db.query('+tick+'SELECT * FROM widgets WHERE id = '+'$'+'{widgetId}'+tick+');'
].join('\n');
const positivePython=[
  'requests.get("https://example.invalid", verify=False)',
  'jwt.decode(token, options={"verify_signature": False})',
  'cursor.execute(f"SELECT * FROM widgets WHERE id = {widget_id}")',
  'yaml.unsafe_load(document)',
  'subprocess.run(command, shell=True)',
  'DEBUG = True'
].join('\n');

test('all twelve rules detect their deliberately synthetic candidate and produce schema-valid evidence',()=>fixture((root,write)=>{
  write('src/client.ts',positiveJS);
  write('app.py',positivePython);
  write('.github/workflows/check.yml','permissions: write-all\n');
  write('compose.yaml','services:\n  app:\n    privileged: true\n');
  const report=auditProject(root);
  assert.equal(report.summary.total,rules.length);
  assert.deepEqual(new Set(ids(report)),new Set(rules.map(r=>r.id)));
  assert.equal(report.summary.byStatus.confirmed,0);
  assert.equal(report.summary.byStatus.suspected,11);
  assert.equal(report.summary.byStatus.informational,1);
  assert.deepEqual(validateReport(report),[]);
  assert.equal(report.scan.filesScanned,4);
  assert.equal(report.scan.truncated,false);
  const secret=report.findings.find(f=>f.ruleId==='CS-SECRET-001');
  assert.deepEqual(secret.location,{path:'src/client.ts',line:3});
  const serialized=JSON.stringify(report);
  assert.doesNotMatch(serialized,/synthetic-credential-12345|example\.invalid|SELECT \* FROM widgets/);
  assert.notEqual(report.findings[0].severity,'info');
  assert.equal(fs.readFileSync(path.join(root,'src','client.ts'),'utf8'),positiveJS);
}));

test('safer alternatives, placeholders, standalone comments and unrelated YAML produce no matches',()=>fixture((root,write)=>{
  write('src/client.js',[
    '// process.env.NODE_TLS_REJECT_UNAUTHORIZED = "0";',
    '/* const tlsOptions={ rejectUnauthorized:false };',
    'const apiKey="not-real-but-hidden-in-comment"; */',
    'const tlsOptions={ rejectUnauthorized: true };',
    'const apiKey=process.env.APP_API_KEY;',
    'const password="example-password";',
    'db.query("SELECT * FROM widgets WHERE id = ?",[widgetId]);'
  ].join('\n'));
  write('app.py',[
    '# requests.get("https://example.invalid", verify=False)',
    'requests.get("https://example.invalid", verify=True)',
    'jwt.decode(token,key,algorithms=["HS256"])',
    'cursor.execute("SELECT * FROM widgets WHERE id = ?", (widget_id,))',
    'yaml.safe_load(document)',
    'subprocess.run(["echo","hello"], shell=False)',
    'DEBUG = False'
  ].join('\n'));
  write('generic.yml','permissions: write-all\nprivileged: true\n');
  write('.github/workflows/check.yml','permissions:\n  contents: read\n');
  write('compose.yml','services:\n  app:\n    privileged: false\n');
  assert.deepEqual(auditProject(root).findings,[]);
}));

test('secret-named, generated, unsupported and ignored files are omitted; no raw content emitted',()=>fixture((root,write)=>{
  const marker='const apiKey="sensitive-fixture-only";';
  write('.env',marker);
  write('credentials.json','{"apiKey":"sensitive-fixture-only"}');
  write('node_modules/pkg/main.js',marker);
  write('.git/config.js',marker);
  write('dist/compiled.js',marker);
  write('src/client.min.js',marker);
  write('package-lock.json','{"apiKey":"sensitive-fixture-only"}');
  write('notes.txt',marker);
  write('binary.js',Buffer.from([0,1,2]));
  write('safe.js','const apiKey=process.env.API_KEY;');
  const report=auditProject(root);
  assert.equal(report.findings.length,0);
  assert.equal(report.scan.filesScanned,1);
  assert.equal(report.scan.omitted.sensitiveNames,2);
  assert.equal(report.scan.omitted.directories,3);
  assert.equal(report.scan.omitted.generatedOrLock,2);
  assert.equal(report.scan.omitted.unsupported,1);
  assert.equal(report.scan.omitted.nonText,1);
  assert.doesNotMatch(JSON.stringify(report),/sensitive-fixture-only|credentials\.json|\.env"/);
}));

test('directory links do not allow scanning outside the approved root', t=>fixture((root,write)=>fixture((outside,outsideWrite)=>{
  outsideWrite('outside.js',positiveJS);
  write('safe.js','const x = 1;');
  try{
    fs.symlinkSync(outside,path.join(root,'linked'),process.platform==='win32'?'junction':'dir');
  }catch(error){
    if(['EPERM','EACCES','ENOSYS'].includes(error.code)){t.skip('Directory links are unavailable in this environment.');return;}
    throw error;
  }
  const report=auditProject(root);
  assert.equal(report.findings.length,0);
  assert.equal(report.scan.omitted.linksOrSpecial,1);
  assert.equal(report.scan.filesScanned,1);
})));

test('bounded scans report coverage and never exceed file, byte, line or finding limits',()=>fixture((root,write)=>{
  write('a.js',positiveJS);
  write('b.js',positiveJS);
  write('c.js','x'.repeat(1000));
  const fileLimit=auditProject(root,{maxFiles:1});
  assert.equal(fileLimit.scan.filesScanned,1);
  assert.equal(fileLimit.scan.truncated,true);
  const byteLimit=auditProject(root,{maxFileBytes:128,maxTotalBytes:128});
  assert(byteLimit.scan.bytesRead<=128);
  assert(byteLimit.scan.omitted.oversized>0);
  const lineLimit=auditProject(root,{maxLineChars:45});
  assert(lineLimit.scan.omitted.longLines>0);
  const findingLimit=auditProject(root,{maxFindings:1});
  assert.equal(findingLimit.findings.length,1);
  assert.equal(findingLimit.scan.truncated,true);
  const entryLimit=auditProject(root,{maxEntries:1});
  assert(entryLimit.scan.entriesVisited<=1);
  assert.equal(entryLimit.scan.truncated,true);
  assert.throws(()=>auditProject(root,{maxFiles:0}),/Invalid/);
  assert.throws(()=>auditProject(root,{maxTotalBytes:2**31}),/Invalid/);
}));

test('repeat scans have stable order and IDs; line numbers preserve CRLF',()=>fixture((root,write)=>{
  write('z.js','// comment\r\n\r\n'+positiveJS.replace(/\n/g,'\r\n'));
  write('a.py',positivePython);
  const a=auditProject(root), b=auditProject(root);
  assert.deepEqual(a,b);
  assert.equal(new Set(a.findings.map(f=>f.id)).size,a.findings.length);
  assert.equal(a.findings.find(f=>f.ruleId==='CS-TLS-001').location.line,3);
  assert.equal(a.findings.find(f=>f.ruleId==='CS-SECRET-001').location.path,'z.js');
}));

test('test and example candidates are labeled rather than silently suppressed',()=>fixture((root,write)=>{
  write('tests/client.test.js',positiveJS);
  write('src/client.js',positiveJS);
  const report=auditProject(root);
  assert.equal(report.findings.length,8);
  const testCandidates=report.findings.filter(f=>f.context==='test-or-example-path');
  assert.equal(testCandidates.length,4);
  assert(testCandidates.every(f=>f.evidence.includes('test or example')));
  assert.equal(report.findings.filter(f=>f.context==='unclassified').length,4);
}));

test('CLI emits JSON and does not execute audited code or fail solely because candidates were found',()=>fixture((root,write)=>{
  write('danger.js',positiveJS+'\nthrow new Error("must not execute");');
  const script=fileURLToPath(new URL('../codesentinel/scripts/audit.mjs',import.meta.url));
  const good=spawnSync(process.execPath,[script,root],{encoding:'utf8'});
  assert.equal(good.status,0,good.stderr);
  const report=JSON.parse(good.stdout);
  assert.equal(report.findings.length,4);
  assert.deepEqual(validateReport(report),[]);
  const bad=spawnSync(process.execPath,[script,path.join(root,'nonexistent')],{encoding:'utf8'});
  assert.equal(bad.status,1);
  assert.equal(bad.stdout,'');
  assert.doesNotMatch(bad.stderr,/nonexistent/);
}));

