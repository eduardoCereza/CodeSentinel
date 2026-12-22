#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const ignoredDirs = new Set(['.git','node_modules','.venv','venv','vendor','dist','build','coverage','.next','.cache','__pycache__','.aws','.ssh','.gnupg']);
const manifests = new Set(['package.json','package-lock.json','npm-shrinkwrap.json','pnpm-lock.yaml','yarn.lock','pyproject.toml','requirements.txt','poetry.lock','pipfile','pipfile.lock','composer.json','composer.lock','go.mod','go.sum','cargo.toml','cargo.lock','gemfile','gemfile.lock','pom.xml','build.gradle','build.gradle.kts','dockerfile','compose.yaml','compose.yml','docker-compose.yml','docker-compose.yaml','makefile']);
const sourceExtensions = new Set(['.js','.mjs','.cjs','.jsx','.ts','.tsx','.py','.java','.kt','.cs','.go','.rs','.php','.rb','.swift','.c','.cpp','.h','.hpp','.sql','.html','.vue','.svelte','.sh','.ps1','.tf']);
const configExtensions = new Set(['.yaml','.yml','.json','.toml','.ini','.conf','.properties']);
const sensitive = n => /^(?:\.env(?:\..*)?|id_(?:rsa|ed25519)|credentials(?:\..*)?|secrets?(?:\..*)?)$/i.test(n) || /\.(?:pem|p12|pfx|key|kdbx)$/i.test(n);
const normalize = p => p.split(path.sep).join('/');

export function inventory(root, {maxEntries=20000, maxDepth=24, maxListed=1000}={}) {
  if (!root) throw new Error('An explicit project root is required.');
  for (const value of [maxEntries,maxDepth,maxListed]) if (!Number.isSafeInteger(value) || value < 1) throw new Error('Limits must be positive integers.');
  const absolute = fs.realpathSync(root);
  if (!fs.statSync(absolute).isDirectory()) throw new Error('Project root must be a directory.');
  const out = {entriesVisited:0, sourceFiles:0, testFiles:0, manifestFiles:[], configFiles:[], extensionCounts:{}, omitted:{ignoredDirectories:0,sensitiveNames:0,symbolicLinks:0,otherTypes:0,unreadable:[],depthLimit:0,listingLimit:0}, truncated:false};
  const stack = [{dir:absolute,depth:0}];
  const add = (arr, item) => { if (arr.length < maxListed) arr.push(item); else {out.omitted.listingLimit++; out.truncated=true;} };
  while (stack.length && out.entriesVisited < maxEntries) {
    const {dir,depth} = stack.pop();
    let handle;
    const dirs=[];
    try {
      handle=fs.opendirSync(dir);
      for (let entry=handle.readSync(); entry; entry=handle.readSync()) {
        if (out.entriesVisited >= maxEntries) {out.truncated=true; break;}
        out.entriesVisited++;
        const name=entry.name, lower=name.toLowerCase(), full=path.join(dir,name), rel=normalize(path.relative(absolute,full));
        if (entry.isSymbolicLink()) {out.omitted.symbolicLinks++;continue;}
        if (sensitive(name)) {out.omitted.sensitiveNames++;continue;}
        if (entry.isDirectory()) {
          if (ignoredDirs.has(lower)) {out.omitted.ignoredDirectories++;continue;}
          if (depth >= maxDepth) {out.omitted.depthLimit++;out.truncated=true;continue;}
          dirs.push({dir:full,depth:depth+1}); continue;
        }
        if (!entry.isFile()) {out.omitted.otherTypes++;continue;}
        const ext=path.extname(lower);
        if (sourceExtensions.has(ext)) {
          out.sourceFiles++;
          out.extensionCounts[ext]=(out.extensionCounts[ext] || 0)+1;
        }
        if (/^(?:test_|spec_)/.test(lower) || /[._-](?:test|spec)\.[^.]+$/.test(lower) || /(?:^|\/)(?:tests?|__tests__|specs?)(?:\/|$)/i.test(rel)) out.testFiles++;
        if (manifests.has(lower) || /(?:\.csproj|\.sln|\.fsproj)$/.test(lower)) add(out.manifestFiles,rel);
        else if (configExtensions.has(ext) || /(?:^|\/)\.github\/workflows\//.test(rel)) add(out.configFiles,rel);
      }
    } catch {add(out.omitted.unreadable,normalize(path.relative(absolute,dir)) || '.');}
    finally {if(handle) handle.closeSync();}
    dirs.sort((a,b)=>a.dir < b.dir ? 1 : a.dir > b.dir ? -1 : 0);
    stack.push(...dirs);
  }
  if (stack.length) out.truncated=true;
  out.manifestFiles.sort();out.configFiles.sort();out.omitted.unreadable.sort();
  out.notes=['Metadata only: no file contents read, no vulnerability checks, no network calls.','Ignored, unlisted or unreadable files have not been reviewed. Counts reflect visited entries.'];
  return out;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    if (process.argv.length !== 3) throw new Error('Usage: node inventory.mjs <project-root>');
    console.log(JSON.stringify(inventory(process.argv[2]),null,2));
  } catch (error) { console.error(error.message); process.exitCode=1; }
}

