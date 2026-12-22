import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {inventory} from '../codesentinel/scripts/inventory.mjs';
import {validateReport} from '../codesentinel/scripts/validate-report.mjs';

test('metadata inventory discovers manifests without exposing file contents or sensitive names', () => {
  const root=fs.mkdtempSync(path.join(os.tmpdir(),'codesentinel-test-'));
  try {
    fs.mkdirSync(path.join(root,'src'));
    fs.mkdirSync(path.join(root,'tests'));
    fs.mkdirSync(path.join(root,'node_modules'));
    fs.writeFileSync(path.join(root,'package.json'),'{}');
    fs.writeFileSync(path.join(root,'src','app.js'),'const secret = "synthetic-value";');
    fs.writeFileSync(path.join(root,'tests','app.test.js'),'// synthetic test');
    fs.writeFileSync(path.join(root,'.env'),'DO_NOT_PRINT_SYNTHETIC=1');
    fs.writeFileSync(path.join(root,'node_modules','ignored.js'),'// ignored');
    const result=inventory(root);
    assert.deepEqual(result.manifestFiles,['package.json']);
    assert.equal(result.sourceFiles,2);
    assert.equal(result.testFiles,1);
    assert.equal(result.omitted.sensitiveNames,1);
    assert.equal(result.omitted.ignoredDirectories,1);
    assert.equal(result.truncated,false);
    assert.doesNotMatch(JSON.stringify(result),/synthetic-value|DO_NOT_PRINT_SYNTHETIC|\.env/);
    assert.equal(inventory(root,{maxEntries:1}).truncated,true);
    assert.throws(()=>inventory(root,{maxEntries:0}),/positive integers/);
  } finally {fs.rmSync(root,{recursive:true,force:true});}
});

const report=()=>({schemaVersion:'1.0',scope:'local synthetic service',mode:'audit',findings:[],tests:[],limitations:[],nextSteps:[]});
const finding=()=>({id:'CS-001',title:'Synthetic finding',domain:'authorization',severity:'high',status:'suspected',confidence:'medium',priority:'P1',evidence:'test fixture',impact:'potential data access',recommendation:'enforce ownership',verification:'proposed negative test',references:[]});
test('report accepts empty and well-formed findings',()=>{
  assert.deepEqual(validateReport(report()),[]);
  const r=report();r.findings.push(finding());assert.deepEqual(validateReport(r),[]);
});
test('report detects duplicate IDs and incompatible confidence',()=>{
  const r=report();r.findings.push(finding(),{...finding(),status:'confirmed',confidence:'low'});
  const errors=validateReport(r);
  assert(errors.some(e=>e.includes('duplicated')));
  assert(errors.some(e=>e.includes('low confidence')));
});
test('report rejects invalid enums, missing evidence and malformed tests',()=>{
  const r=report();r.findings.push({...finding(),severity:'urgent',evidence:''});r.tests.push({name:'test',status:'unknown'});
  assert.equal(validateReport(r).length,4);
  assert.notEqual(validateReport(null).length,0);
});

