import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {decodeReport,MAX_REPORT_BYTES} from './scanner-runner.mjs';
import {testPath} from './qa-analysis.mjs';
import {normalizeTestReport} from './qa-reports.mjs';

export function nodeTestInvocation(root,files){
  const base=fs.realpathSync(root);
  if(!Array.isArray(files)||!files.length||files.length>50||new Set(files).size!==files.length)throw new Error('Explicit unique test files required (maximum 50).');
  const targets=[];
  for(const file of files){
    if(typeof file!=='string'||!file||path.isAbsolute(file)||path.win32.isAbsolute(file)||file.includes(':')||
      file.replace(/\\/g,'/').split('/').includes('..')||!/\.(?:js|mjs|cjs)$/i.test(file)||!testPath(file.replace(/\\/g,'/')))throw new Error('Only explicit conventional JavaScript test files within the project are allowed.');
    const abs=path.resolve(base,file),resolved=fs.realpathSync(abs),rel=path.relative(base,resolved);
    if(!rel||rel==='..'||rel.startsWith('..'+path.sep)||path.isAbsolute(rel)||!fs.lstatSync(abs).isFile())throw new Error('Test file is outside the project or not a regular file.');
    // Reject redirected paths, not just a symbolic-link leaf.
    if(path.relative(abs,resolved)!=='')throw new Error('Linked test paths are not allowed.');
    targets.push(resolved);
  }
  const reporter=new URL('./qa-node-reporter.mjs',import.meta.url).href;
  return {exe:process.execPath,cwd:base,args:['--test','--test-concurrency=1','--test-reporter='+reporter,'--',...targets]};
}
function safeEnv(){
  const allow=new Set(['PATH','PATHEXT','SYSTEMROOT','WINDIR','COMSPEC','TEMP','TMP','TMPDIR','HOME','USERPROFILE','LOCALAPPDATA','APPDATA','SYSTEMDRIVE','LANG','LC_ALL']);
  return Object.fromEntries(Object.entries(process.env).filter(([name])=>allow.has(name.toUpperCase())));
}
export function runNodeTests(root,files,{spawn=spawnSync}={}){
  let invocation;
  try{invocation=nodeTestInvocation(root,files);}catch{return {status:'blocked',reason:'invalid-or-unavailable-explicit-test-file',mode:'executed'};}
  let child;
  try{child=spawn(invocation.exe,invocation.args,{cwd:invocation.cwd,env:safeEnv(),shell:false,windowsHide:true,timeout:120000,maxBuffer:MAX_REPORT_BYTES,stdio:['ignore','pipe','pipe']});}
  catch{return {status:'blocked',reason:'test-process-could-not-start',mode:'executed'};}
  const exitCode=Number.isInteger(child.status)?child.status:null;
  if(child.error||child.signal||exitCode===null)return {status:'blocked',reason:'timeout-or-output-limit',mode:'executed',exitCode};
  try{
    const raw=decodeReport(child.stdout),report=normalizeTestReport(raw);
    if(raw.format!=='codesentinel-node-test-v1'||report.status==='invalid')return {status:'blocked',reason:'missing-valid-summary',mode:'executed',exitCode};
    if((exitCode===0)!==report.counts.success)return {...report,status:'partial',reason:'exit-summary-mismatch',mode:'executed',exitCode};
    return {...report,mode:'executed',exitCode};
  }catch{return {status:'blocked',reason:'missing-valid-summary',mode:'executed',exitCode};}
}

