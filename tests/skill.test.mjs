import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import {fileURLToPath} from 'node:url';

const root=path.resolve(path.dirname(fileURLToPath(import.meta.url)),'../codesentinel');
test('portable skill has required name, description and existing linked resources',()=>{
  const file=fs.readFileSync(path.join(root,'SKILL.md'),'utf8');
  const front=file.match(/^---\r?\n([\s\S]*?)\r?\n---\r?\n/);
  assert(front);
  const name=front[1].match(/^name:\s*([a-z0-9-]+)$/m)?.[1];
  const description=front[1].match(/^description:\s*(.+)$/m)?.[1];
  assert.equal(name,path.basename(root));assert(description && description.length<=1024);
  assert(file.split(/\r?\n/).length<500);
  for(const [,relative] of file.matchAll(/\]\((references\/[^)]+)\)/g)){
    assert(fs.existsSync(path.join(root,relative)),relative);
  }
  assert(fs.existsSync(path.join(root,'scripts','inventory.mjs')));
  assert(fs.existsSync(path.join(root,'scripts','validate-report.mjs')));
});

