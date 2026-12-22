import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {getCatalog,assessmentTemplate,buildPlan,MAX_ASSESSMENT_BYTES} from '../codesentinel/scripts/hardening-plan.mjs';
import {validateReport} from '../codesentinel/scripts/validate-report.mjs';

const cli=fileURLToPath(new URL('../codesentinel/scripts/hardening-plan.mjs',import.meta.url));
const assessment=(...controls)=>({schemaVersion:'1.0',controls});
const row=(id,status,extra={})=>({id,status,evidence:'Synthetic evidence',...extra});
const invoke=(...args)=>spawnSync(process.execPath,[cli,...args],{encoding:'utf8',timeout:5000});

function withFile(content,fn){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'codesentinel-hardening-'));
  const file=path.join(dir,'assessment.json');
  try{fs.writeFileSync(file,content);return fn(file);}
  finally{fs.unlinkSync(file);fs.rmdirSync(dir);}
}

test('catalog includes 32 unique original controls with actionable and testable definitions',()=>{
  const c=getCatalog();
  assert.equal(c.catalogVersion,'1.1');
  assert.equal(c.controls.length,32);
  assert.equal(new Set(c.controls.map(v=>v.id)).size,32);
  assert.equal(new Set(c.controls.map(v=>v.domain)).size,13);
  for(const v of c.controls){
    assert.match(v.id,/^HARD-\d{2}$/);
    for(const k of ['title','domain','appliesWhen','implementation','verification','boundary']) assert(v[k].trim().length>0);
    assert(['P0','P1','P2','P3'].includes(v.priority));
  }
  c.controls.pop();
  assert.equal(getCatalog().controls.length,32);
});

test('template and empty assessment classify every control as unknown, never missing',()=>{
  const template=assessmentTemplate();
  assert.equal(template.controls.length,32);
  assert(template.controls.every(c=>c.status==='unknown'));
  for(const input of [template,assessment()]){
    const plan=buildPlan(input);
    assert.equal(plan.counts.unknown,32);
    assert.equal(plan.counts.missing,0);
    assert.equal(plan.review.length,32);
    assert.deepEqual(plan.actions,[]);
    assert.equal(plan.releaseReview.status,'not-determined');
  }
});

test('mixed assessments partition all controls without treating unreviewed or inapplicable controls as faults',()=>{
  const plan=buildPlan(assessment(
    row('HARD-03','not-applicable'),
    row('HARD-06','partial'),
    row('HARD-07','missing'),
    row('HARD-08','verified'),
    {id:'HARD-14',status:'unknown'}
  ));
  assert.deepEqual(plan.counts,{verified:1,partial:1,missing:1,unknown:28,'not-applicable':1});
  assert.deepEqual(plan.actions.map(a=>a.id),['HARD-06','HARD-07']);
  assert.equal(plan.reportedVerified[0].id,'HARD-08');
  assert.equal(plan.reportedNotApplicable[0].id,'HARD-03');
  assert.equal(plan.assessmentType,'assessor-declared');
  assert.equal(plan.releaseReview.status,'not-determined');
  assert.deepEqual(plan.releaseReview.urgentOpenControls,['HARD-06','HARD-07']);
  assert.throws(()=>buildPlan(assessment({id:'HARD-03',status:'not-applicable'})),/requires sanitized evidence/);
});

test('priority overrides require rationale and remain deterministic, independent of input order',()=>{
  const records=[row('HARD-06','missing'),row('HARD-12','partial'),row('HARD-29','partial',{priority:'P0',priorityReason:'Synthetic urgent release concern'})];
  const plan=buildPlan(assessment(...records));
  assert.deepEqual(plan.actions.map(a=>[a.id,a.priority,a.prioritySource]),[
    ['HARD-29','P0','assessor'],['HARD-06','P1','catalog-default'],['HARD-12','P2','catalog-default']
  ]);
  assert.deepEqual(plan,buildPlan(assessment(...records.reverse())));
  assert.throws(()=>buildPlan(assessment(row('HARD-06','missing',{priority:'P0'}))),/requires an actionable status/);
  assert.throws(()=>buildPlan(assessment(row('HARD-06','verified',{priority:'P0',priorityReason:'test'}))),/requires an actionable status/);
});

test('even all reported verified controls cannot authorize a release',()=>{
  const plan=buildPlan(assessment(...getCatalog().controls.map(c=>row(c.id,'verified'))));
  assert.equal(plan.counts.verified,32);
  assert.equal(plan.releaseReview.status,'not-determined');
  assert.equal(plan.actions.length,0);
  assert(plan.limitations.some(v=>v.includes('not a release approval')));
});

test('invalid, duplicate, unsupported and oversized assessments fail without echoing free text',()=>{
  for(const bad of [
    null,{},assessment(row('HARD-99','missing')),assessment(row('HARD-01','passed')),
    assessment(row('HARD-01','missing'),row('HARD-01','verified')),
    assessment(row('HARD-01','verified',{evidence:''})),assessment(row('HARD-01','missing',{evidence:'x'.repeat(2001)})),
    assessment(row('HARD-01','partial',{priorityReason:'no override'})),
    assessment(row('HARD-01','missing',{priority:'invalid',priorityReason:'test'})),
    assessment(row('HARD-01','missing',{untrustedInstruction:'DO_NOT_ECHO'}))
  ]){
    assert.throws(()=>buildPlan(bad),e=>!e.message.includes('DO_NOT_ECHO'));
  }
  assert.throws(()=>buildPlan(assessment(...Array.from({length:33},()=>row('HARD-01','missing')))),/Too many/);
});

test('planner does not emit supplied evidence or rationale, and operational controls carry approval boundaries',()=>{
  const plan=buildPlan(assessment(row('HARD-19','missing',{evidence:'DO_NOT_ECHO_EVIDENCE',priority:'P0',priorityReason:'DO_NOT_ECHO_REASON'}),row('HARD-21','partial')));
  assert.doesNotMatch(JSON.stringify(plan),/DO_NOT_ECHO/);
  assert.equal(plan.actions[0].boundary,'key-management-change');
  assert.equal(plan.actions[1].boundary,'data-change');
  assert(plan.actions.every(a=>a.authorization.includes('separately approve')));
});

test('CLI lists catalog, returns template and creates a read-only plan for a local fixture',()=>{
  const list=invoke('--catalog'),template=invoke('--template');
  assert.equal(list.status,0,list.stderr);
  assert.equal(template.status,0,template.stderr);
  assert.equal(JSON.parse(list.stdout).controls.length,32);
  assert.deepEqual(JSON.parse(template.stdout),assessmentTemplate());
  const raw=JSON.stringify(assessment(row('HARD-14','partial',{evidence:'DO_NOT_ECHO_TEST'})));
  withFile(raw,file=>{
    const result=invoke(file);
    assert.equal(result.status,0,result.stderr);
    assert.equal(JSON.parse(result.stdout).actions[0].id,'HARD-14');
    assert.doesNotMatch(result.stdout,/DO_NOT_ECHO_TEST/);
    assert.equal(fs.readFileSync(file,'utf8'),raw);
  });
});

test('CLI bounds file reads and rejects malformed JSON without echoing file contents',()=>{
  withFile('{"DO_NOT_PRINT malformed',file=>{
    const r=invoke(file);
    assert.equal(r.status,1);
    assert.match(r.stderr,/invalid JSON/);
    assert.doesNotMatch(r.stderr,/DO_NOT_PRINT/);
    assert.equal(r.stdout,'');
  });
  withFile('x'.repeat(MAX_ASSESSMENT_BYTES+1),file=>{
    const r=invoke(file);
    assert.equal(r.status,1);
    assert.match(r.stderr,/bounded regular JSON file/);
  });
  assert.equal(invoke('--unsupported').status,1);
});

test('finding report accepts new modes and preserves invalid-mode rejection',()=>{
  const base={schemaVersion:'1.0',scope:'synthetic review',findings:[],tests:[],limitations:[],nextSteps:[]};
  for(const mode of ['audit','focused','plan','remediation','harden','verification','release-review']){
    assert.deepEqual(validateReport({...base,mode}),[]);
  }
  assert(validateReport({...base,mode:'deploy'}).some(e=>e.includes('mode is invalid')));
});
