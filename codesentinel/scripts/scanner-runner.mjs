// Explicit opt-in scanner invocation. No package installation, downloads,
// shell interpolation, automatic project execution or raw diagnostic output.
import fs from 'node:fs';
import path from 'node:path';
import {spawnSync} from 'node:child_process';
import {TextDecoder} from 'node:util';
import {scannerNames} from './scanner-adapters.mjs';

export const MAX_REPORT_BYTES=16*1024*1024;
const decoder=new TextDecoder('utf-8',{fatal:true});
export function decodeReport(data){
  if(typeof data==='string') data=Buffer.from(data,'utf8');
  if(!Buffer.isBuffer(data)||!data.length||data.length>MAX_REPORT_BYTES) throw new Error('Invalid report size.');
  try{return JSON.parse(decoder.decode(data).replace(/^\uFEFF/,''));}
  catch{throw new Error('Malformed UTF-8 JSON report.');}
}
export function readReport(file){
  let fd;
  try{
    if(!file||!fs.lstatSync(file).isFile()) throw new Error('Invalid report file.');
    fd=fs.openSync(file,fs.constants.O_RDONLY|(fs.constants.O_NOFOLLOW??0));
    const before=fs.fstatSync(fd);
    if(!before.isFile()||before.size<1||before.size>MAX_REPORT_BYTES) throw new Error('Invalid report size.');
    const buffer=Buffer.alloc(before.size);
    let offset=0;
    while(offset<buffer.length){
      const n=fs.readSync(fd,buffer,offset,buffer.length-offset,null);
      if(n===0) break;offset+=n;
    }
    const after=fs.fstatSync(fd);
    if(offset!==buffer.length||after.size!==before.size||after.mtimeMs!==before.mtimeMs) throw new Error('Report changed during read.');
    return decodeReport(buffer);
  } finally {if(fd!==undefined)fs.closeSync(fd);}
}
function trustedFile(file,{executable=false}={}){
  if(typeof file!=='string'||!path.isAbsolute(file)) throw new Error('An explicit absolute trusted file path is required.');
  const resolved=fs.realpathSync(file);
  if(!fs.statSync(resolved).isFile()) throw new Error('Expected a regular file.');
  if(executable&&process.platform==='win32'&&path.extname(resolved).toLowerCase()!=='.exe') throw new Error('Windows scanner must be an executable, not a shell wrapper.');
  if(executable&&process.platform!=='win32') fs.accessSync(resolved,fs.constants.X_OK);
  return resolved;
}
export function invocation(tool,root,binary,semgrepConfig){
  if(!scannerNames.includes(tool)) throw new Error('Unknown scanner.');
  const exe=trustedFile(binary,{executable:true});
  const target=fs.realpathSync(root);
  if(!fs.statSync(target).isDirectory())throw new Error('Expected project root.');
  let args;
  if(tool==='semgrep'){
    const config=trustedFile(semgrepConfig);
    if(!/\.ya?ml$/i.test(config))throw new Error('Semgrep requires a reviewed local YAML rules file.');
    args=['scan','--config',config,'--json','--metrics=off','--disable-version-check',target];
  }else if(tool==='gitleaks'){
    args=['dir','--no-banner','--no-color','--redact=100','--report-format=json','--report-path=-','--exit-code=42',target];
  }else if(tool==='trivy'){
    args=['filesystem','--format=json','--scanners=vuln,misconfig,secret','--skip-db-update','--skip-java-db-update','--skip-check-update','--skip-version-check','--skip-vex-repo-update','--offline-scan','--exit-code=0',target];
  }else{
    args=['scan','source','--recursive','--offline','--format=json',target];
  }
  return {exe,args,target};
}
function controlledEnvironment(){
  // Retain OS/runtime essentials and explicitly documented cache locations;
  // exclude API keys, proxy settings and arbitrary tool-option env variables.
  const allow=new Set(['PATH','PATHEXT','SYSTEMROOT','WINDIR','COMSPEC','TEMP','TMP','TMPDIR','HOME','USERPROFILE','LOCALAPPDATA','APPDATA','SYSTEMDRIVE','HOMEDRIVE','HOMEPATH','XDG_CACHE_HOME','XDG_CONFIG_HOME','LANG','LC_ALL','TRIVY_CACHE_DIR','OSV_SCANNER_LOCAL_DB_CACHE_DIRECTORY']);
  return Object.fromEntries(Object.entries(process.env).filter(([k])=>allow.has(k.toUpperCase())));
}
export function executeScanner(tool,root,binary,config,{spawn=spawnSync}={}){
  let command;
  try{command=invocation(tool,root,binary,config);}
  catch{return {status:'unavailable',reason:'invalid-or-unavailable-trusted-tool-or-configuration',exitCode:null,raw:null};}
  let child;
  try{
    child=spawn(command.exe,command.args,{
      cwd:command.target,env:controlledEnvironment(),shell:false,windowsHide:true,
      timeout:120000,maxBuffer:MAX_REPORT_BYTES,stdio:['ignore','pipe','pipe']
    });
  }catch{return {status:'failed',reason:'scanner-could-not-start',exitCode:null,raw:null};}
  const exitCode=Number.isInteger(child.status)?child.status:null;
  if(child.error||child.signal||exitCode===null) return {status:'failed',reason:'scanner-execution-timeout-or-output-limit',exitCode,raw:null};
  let raw;
  try{raw=decodeReport(child.stdout);}
  catch{return {status:'failed',reason:'missing-malformed-or-oversized-json',exitCode,raw:null};}
  const expected=exitCode===0||(tool==='gitleaks'&&exitCode===42)||(tool==='osv'&&exitCode===1);
  // A nonstandard exit with parseable output is retained as explicitly partial
  // evidence, never represented as a clean completed scan.
  return {status:expected?'completed':'partial',reason:expected?'scanner-returned-json':'nonstandard-scanner-exit',exitCode,raw};
}

