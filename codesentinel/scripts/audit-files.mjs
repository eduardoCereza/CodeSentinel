// Bounded, read-only local file collection; no network or project execution.
import fs from 'node:fs';
import path from 'node:path';
import {TextDecoder} from 'node:util';
import {languageFor,supportedLanguages} from './audit-rules.mjs';

export const defaultLimits = Object.freeze({
  maxEntries:20000,
  maxFiles:2500,
  maxDepth:24,
  maxFileBytes:256*1024,
  maxTotalBytes:32*1024*1024,
  maxLineChars:8192,
  maxFindings:500
});
const ignoreDirs = new Set(['.git','.svn','.hg','node_modules','vendor','.venv','venv','dist','build','coverage','.next','.cache','__pycache__','.aws','.ssh','.gnupg','.idea','reports','target','bin','obj']);
const ignoredNames = new Set(['package-lock.json','npm-shrinkwrap.json','pnpm-lock.yaml','yarn.lock','composer.lock','poetry.lock','pipfile.lock','cargo.lock','go.sum']);
const sensitiveName = n => /^(?:\.env(?:\..*)?|id_(?:rsa|ed25519)|credentials?(?:\..*)?|secrets?(?:\..*)?)$/i.test(n) || /\.(?:pem|p12|pfx|key|kdbx)$/i.test(n);
const isMinified = n => /\.min\.(?:js|css)$/i.test(n) || /\.bundle\.js$/i.test(n);
const slash = p => p.split(path.sep).join('/');
const decoder = new TextDecoder('utf-8',{fatal:true});
const unsafePath = p => /[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/.test(p);
const isWithin = (root,target) => {
  const relative=path.relative(root,target);
  return relative==='' || (!path.isAbsolute(relative) && relative!=='..' && !relative.startsWith('..'+path.sep));
};

export function normalizeLimits(options={}) {
  if (typeof options!=='object' || options===null || Array.isArray(options)) throw new Error('Limits must be an object.');
  const normalized={...defaultLimits,...options};
  for (const key of Object.keys(normalized)) {
    if (!(key in defaultLimits) || !Number.isSafeInteger(normalized[key]) || normalized[key]<1 || normalized[key]>defaultLimits[key]) {
      throw new Error('Invalid or excessive audit limit: '+key);
    }
  }
  return normalized;
}

function readBounded(file, root, maximum, stats) {
  let fd;
  try {
    const canonical=fs.realpathSync(file);
    if (!isWithin(root,canonical)) {stats.omitted.outsideRoot++;return null;}
    if (!fs.lstatSync(file).isFile()) {stats.omitted.linksOrSpecial++;return null;}
    fd=fs.openSync(file,fs.constants.O_RDONLY | (fs.constants.O_NOFOLLOW ?? 0));
    const before=fs.fstatSync(fd);
    if (!before.isFile()) {stats.omitted.linksOrSpecial++;return null;}
    if (before.size>maximum) {stats.omitted.oversized++;return null;}
    const data=Buffer.alloc(before.size);
    let offset=0;
    while (offset<data.length) {
      const n=fs.readSync(fd,data,offset,data.length-offset,null);
      if(n===0) break;
      offset+=n;
      stats.bytesRead+=n;
    }
    const after=fs.fstatSync(fd);
    if (offset!==before.size || after.size!==before.size || after.mtimeMs!==before.mtimeMs) {
      stats.omitted.changed++; return null;
    }
    if (data.includes(0)) {stats.omitted.nonText++;return null;}
    try {return decoder.decode(data);} catch {stats.omitted.nonText++;return null;}
  } catch {
    stats.omitted.unreadable++; return null;
  } finally {if(fd!==undefined) fs.closeSync(fd);}
}

export function visitProject(root, limits, onFile) {
  if(typeof root!=='string' || !root.trim()) throw new Error('An explicit project root is required.');
  const realRoot=fs.realpathSync(root);
  if(!fs.statSync(realRoot).isDirectory()) throw new Error('Project root must be a directory.');
  const stats={
    entriesVisited:0, filesScanned:0, bytesRead:0,
    languages:{}, truncated:false, omitted:{
      directories:0, unsupported:0, sensitiveNames:0, generatedOrLock:0,
      linksOrSpecial:0, outsideRoot:0, unsafePath:0, unreadable:0,
      oversized:0, nonText:0, changed:0, depthLimit:0, longLines:0
    }
  };
  const pending=[{dir:realRoot,depth:0}];
  let halted=false;
  while(pending.length && !halted) {
    if (stats.entriesVisited>=limits.maxEntries || stats.filesScanned>=limits.maxFiles ||
        stats.bytesRead>=limits.maxTotalBytes) {stats.truncated=true;break;}
    const {dir,depth}=pending.pop();
    let handle;
    const entries=[];
    try {
      if(!isWithin(realRoot,fs.realpathSync(dir)) || !fs.lstatSync(dir).isDirectory()) {stats.omitted.outsideRoot++;continue;}
      handle=fs.opendirSync(dir);
      for(let e=handle.readSync();e;e=handle.readSync()) {
        if(stats.entriesVisited>=limits.maxEntries) {stats.truncated=true;break;}
        stats.entriesVisited++;entries.push(e);
      }
    } catch {stats.omitted.unreadable++;}
    finally {if(handle) handle.closeSync();}
    entries.sort((a,b)=>a.name<b.name?-1:a.name>b.name?1:0);
    const children=[];
    for(const e of entries) {
      if(stats.filesScanned>=limits.maxFiles || stats.bytesRead>=limits.maxTotalBytes) {
        stats.truncated=true;halted=true;break;
      }
      const lower=e.name.toLowerCase(), full=path.join(dir,e.name);
      const relative=slash(path.relative(realRoot,full));
      if(unsafePath(relative)) {stats.omitted.unsafePath++;continue;}
      if(e.isSymbolicLink()) {stats.omitted.linksOrSpecial++;continue;}
      if(sensitiveName(e.name)) {stats.omitted.sensitiveNames++;continue;}
      if(e.isDirectory()) {
        if(ignoreDirs.has(lower)) {stats.omitted.directories++;continue;}
        if(depth>=limits.maxDepth) {stats.omitted.depthLimit++;stats.truncated=true;continue;}
        children.push({dir:full,depth:depth+1});continue;
      }
      if(!e.isFile()){stats.omitted.linksOrSpecial++;continue;}
      if(ignoredNames.has(lower)||isMinified(lower)) {stats.omitted.generatedOrLock++;continue;}
      const language=languageFor(relative);
      if(!language||!supportedLanguages.has(language)) {stats.omitted.unsupported++;continue;}
      const maximum=Math.min(limits.maxFileBytes,limits.maxTotalBytes-stats.bytesRead);
      const text=readBounded(full,realRoot,maximum,stats);
      if(text===null) continue;
      stats.filesScanned++;
      stats.languages[language]=(stats.languages[language]||0)+1;
      if(onFile({path:relative,language,text},stats)===false) {
        stats.truncated=true;halted=true;break;
      }
    }
    if(children.length) pending.push(...children.reverse());
  }
  return stats;
}

