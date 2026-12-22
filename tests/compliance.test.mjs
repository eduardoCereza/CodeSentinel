import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import {fileURLToPath} from 'node:url';
import {spawnSync} from 'node:child_process';
import {getFeatures,parseProfile,applicability} from '../codesentinel/scripts/project-profile.mjs';
import {getComplianceCatalog,complianceTemplate,buildCompliancePlan,MAX_ASSESSMENT_BYTES} from '../codesentinel/scripts/compliance-plan.mjs';
import {getCatalog,buildPlan} from '../codesentinel/scripts/hardening-plan.mjs';
import {validateReport} from '../codesentinel/scripts/validate-report.mjs';

const cli=fileURLToPath(new URL('../codesentinel/scripts/compliance-plan.mjs',import.meta.url));
const feature=(state,evidence='Synthetic scope evidence')=>({state,evidence});
const input=(projectProfile={},controls=[])=>({schemaVersion:'1.0',jurisdiction:'BR',projectProfile,controls});
const row=(id,status,evidence={technical:'Synthetic observation'},extra={})=>({id,status,evidence,...extra});
const byId=(list,id)=>list.find(r=>r.id===id);
const invoke=(...args)=>spawnSync(process.execPath,[cli,...args],{encoding:'utf8',timeout:5000});
function withFile(content,fn){
  const dir=fs.mkdtempSync(path.join(os.tmpdir(),'codesentinel-compliance-'));
  const file=path.join(dir,'assessment.json');
  try{fs.writeFileSync(file,content);return fn(file);}
  finally{fs.unlinkSync(file);fs.rmdirSync(dir);}
}

test('catalog has 30 unique controls with valid official references, evidence categories, owners and capability clauses',()=>{
  const c=getComplianceCatalog();
  assert.equal(c.jurisdiction,'BR');
  assert.equal(c.controls.length,30);
  assert.equal(new Set(c.controls.map(r=>r.id)).size,30);
  assert(Object.keys(getFeatures().features).length>=40);
  for(const control of c.controls){
    assert.match(control.id,/^BR-\d{2}$/);
    assert(control.refs.length&&control.reviewOwners.length&&control.requiredEvidence.length);
    assert(control.requiredEvidence.every(t=>['technical','documentary','operational'].includes(t)));
    assert(['legal-context','guidance','best-practice'].includes(control.kind));
    assert(control.implementation&&control.verification&&control.appliesWhen);
    for(const ref of control.refs) assert(c.sources[ref.split(' ')[0]],ref);
    assert(['always-review','undetermined'].includes(applicability(control,new Map())));
  }
  for(const source of Object.values(c.sources)) assert.match(source.url,/^https:\/\//);
  for(const control of getCatalog().controls) assert(['always-review','undetermined'].includes(applicability(control,new Map())));
});

test('omitted features remain unknown; no SaaS assumption and no automatic compliance or release approval',()=>{
  const plan=buildCompliancePlan(complianceTemplate());
  assert.equal(plan.counts.unknown,30);
  assert.equal(plan.actions.length,0);
  assert.equal(plan.scopeExclusions.length,0);
  assert.equal(byId(plan.review,'BR-25').applicability,'undetermined');
  assert.equal(plan.legalDetermination,'not-determined');
  assert.equal(plan.releaseReview,'not-determined');
});

test('one-time online consumer purchase excludes subscription renewal but retains applicable price, cancellation and refund review',()=>{
  const plan=buildCompliancePlan(input({
    consumer_relationship:feature('present'),online_contracting:feature('present'),
    paid_offering:feature('present'),subscriptions:feature('absent')
  }));
  assert.equal(byId(plan.scopeExclusions,'BR-25').applicability,'not-applicable-candidate');
  for(const id of ['BR-22','BR-23','BR-24','BR-26','BR-27']) assert.equal(byId(plan.review,id).applicability,'applicable-candidate');
  assert.equal(plan.actions.length,0);
  assert.equal(plan.counts.unknown,30);
});

test('offline tool without consumer relationship/tracking does not generate billing, cookies or consumer implementation tasks',()=>{
  const plan=buildCompliancePlan(input({
    consumer_relationship:feature('absent'),online_contracting:feature('absent'),subscriptions:feature('absent'),
    browser_tracking:feature('absent'),personal_data:feature('absent'),internet_application:feature('absent'),
    external_software:feature('present')
  }));
  for(const id of ['BR-04','BR-07','BR-21','BR-22','BR-23','BR-24','BR-25','BR-26','BR-27']) assert(byId(plan.scopeExclusions,id),id);
  assert.equal(byId(plan.review,'BR-29').applicability,'applicable-candidate');
  assert.equal(plan.actions.length,0);
});

test('subscription capability alone does not establish consumer applicability; OR and AND preserve unknown states',()=>{
  const plan=buildCompliancePlan(input({subscriptions:feature('present')}));
  assert.equal(byId(plan.review,'BR-25').applicability,'undetermined');
  assert.equal(byId(plan.review,'BR-26').applicability,'undetermined');
  const withConsumer=buildCompliancePlan(input({subscriptions:feature('present'),consumer_relationship:feature('present')}));
  assert.equal(byId(withConsumer.review,'BR-25').applicability,'applicable-candidate');
  assert.equal(byId(withConsumer.review,'BR-26').applicability,'applicable-candidate');
});

test('adaptive security plans distinguish delegates, browserless tools and missing facts',()=>{
  const plan=buildPlan({schemaVersion:'1.0',projectProfile:{
    authenticated_identities:feature('present'),local_passwords:feature('absent'),
    browser_rendering:feature('absent'),api:feature('unknown')
  },controls:[]});
  assert.equal(byId(plan.review,'HARD-02').applicability,'applicable-candidate');
  assert(byId(plan.scopeExclusions,'HARD-03'));
  assert(byId(plan.scopeExclusions,'HARD-10'));
  assert.equal(byId(plan.review,'HARD-16').applicability,'undetermined');
  assert.equal(plan.actions.length,0);
});

test('contradictory project capability and assessor declaration require scope review instead of applying a fix',()=>{
  const plan=buildCompliancePlan(input({subscriptions:feature('absent'),consumer_relationship:feature('present')},[row('BR-25','gap')]));
  assert(byId(plan.scopeConflicts,'BR-25'));
  assert(!byId(plan.actions,'BR-25'));
  const other=buildCompliancePlan(input({subscriptions:feature('present'),consumer_relationship:feature('present')},[{id:'BR-25',status:'not-applicable',rationale:'Synthetic unresolved exception'}]));
  assert(byId(other.scopeConflicts,'BR-25'));
  const hard=buildPlan({schemaVersion:'1.0',projectProfile:{local_passwords:feature('absent')},controls:[{id:'HARD-03',status:'missing',evidence:'Synthetic conflict'}]});
  assert(byId(hard.scopeConflicts,'HARD-03'));
  assert.equal(hard.actions.length,0);
});

test('known feature states require evidence and invalid fields fail without exposing supplied text',()=>{
  assert.equal(parseProfile({subscriptions:{state:'unknown'}}).get('subscriptions'),'unknown');
  for(const p of [null,[],{unknown_feature:feature('present')},{subscriptions:{state:'absent'}},{subscriptions:{state:'yes'}},{subscriptions:{state:'present',evidence:'x'.repeat(2001)}},{subscriptions:{state:'present',evidence:'DO_NOT_PRINT',command:'DO_NOT_PRINT'}}]){
    assert.throws(()=>parseProfile(p),e=>!e.message.includes('DO_NOT_PRINT'));
  }
});

test('supported control requires all specified technical, documentary and operational evidence categories',()=>{
  assert.throws(()=>buildCompliancePlan(input({},[row('BR-08','supported')])),/all specified evidence categories/);
  const plan=buildCompliancePlan(input({},[
    row('BR-08','supported',{technical:'Synthetic flow',documentary:'Synthetic policy',operational:'Synthetic routing'}),
    row('BR-23','partial',{technical:'Synthetic gap'})
  ]));
  assert.deepEqual(byId(plan.reportedSupported,'BR-08').missingEvidenceCategories,[]);
  assert.deepEqual(byId(plan.actions,'BR-23').missingEvidenceCategories,['documentary']);
  assert.equal(plan.legalDetermination,'not-determined');
  assert(byId(plan.reportedSupported,'BR-08').reviewOwners.includes('qualified-legal-review'));
});

test('non-BR scope, duplicate IDs, unsupported status, malformed evidence and missing rationale are rejected',()=>{
  for(const bad of [
    {...input(),jurisdiction:'US'}, {...input(),jurisdiction:undefined},null,
    input({},[row('BR-99','gap')]),input({},[row('BR-02','gap'),row('BR-02','partial')]),
    input({},[row('BR-02','compliant')]),input({},[row('BR-02','gap',{})]),
    input({},[row('BR-02','gap',{unsupported:'DO_NOT_ECHO'})]),input({},[{id:'BR-25',status:'not-applicable'}]),
    input({},[row('BR-02','gap',null)]),input({},[row('BR-02','gap',{technical:'x'.repeat(2001)})])
  ]) assert.throws(()=>buildCompliancePlan(bad),e=>!e.message.includes('DO_NOT_ECHO'));
});

test('planning priority is stable and no supplied evidence, rationale or profile text is echoed',()=>{
  const profile={consumer_relationship:feature('present','DO_NOT_PRINT_PROFILE')};
  const rows=[row('BR-23','partial',{technical:'DO_NOT_PRINT_EVIDENCE'}),row('BR-18','gap',{documentary:'Synthetic observation'},{priority:'P0',priorityReason:'DO_NOT_PRINT_REASON'}),
    {id:'BR-25',status:'not-applicable',rationale:'DO_NOT_PRINT_RATIONALE'}];
  const plan=buildCompliancePlan(input(profile,rows));
  assert.deepEqual(plan.actions.map(r=>r.id),['BR-18','BR-23']);
  assert.deepEqual(plan,buildCompliancePlan(input(profile,[...rows].reverse())));
  assert.doesNotMatch(JSON.stringify(plan),/DO_NOT_PRINT/);
  assert.throws(()=>buildCompliancePlan(input({},[row('BR-23','gap',{technical:'test'},{priority:'P0'})])),/priority override/);
});

test('all reported support cannot certify compliance or release; actual evidence must still be reviewed',()=>{
  const rows=getComplianceCatalog().controls.map(c=>row(c.id,'supported',Object.fromEntries(c.requiredEvidence.map(t=>[t,'Synthetic evidence']))));
  const plan=buildCompliancePlan(input({},rows));
  assert.equal(plan.counts.supported,30);
  assert.equal(plan.legalDetermination,'not-determined');
  assert.equal(plan.releaseReview,'not-determined');
});

test('compliance CLI reads only the bounded explicit assessment, emits features/catalog/template and does not change input',()=>{
  for(const flag of ['--features','--catalog','--template']) assert.equal(invoke(flag).status,0);
  assert.deepEqual(JSON.parse(invoke('--template').stdout),complianceTemplate());
  const raw=JSON.stringify(input({subscriptions:feature('absent','DO_NOT_ECHO')}));
  withFile(raw,file=>{
    const res=invoke(file);
    assert.equal(res.status,0,res.stderr);
    assert(byId(JSON.parse(res.stdout).scopeExclusions,'BR-25'));
    assert.doesNotMatch(res.stdout,/DO_NOT_ECHO/);
    assert.equal(fs.readFileSync(file,'utf8'),raw);
  });
  withFile('{"DO_NOT_ECHO invalid',file=>{
    const res=invoke(file);
    assert.equal(res.status,1);
    assert.match(res.stderr,/invalid JSON/);
    assert.doesNotMatch(res.stderr,/DO_NOT_ECHO/);
  });
  withFile('x'.repeat(MAX_ASSESSMENT_BYTES+1),file=>assert.equal(invoke(file).status,1));
});

test('compliance report mode is recognized; legal approval is not a mode',()=>{
  const base={schemaVersion:'1.0',scope:'synthetic',findings:[],tests:[],limitations:[],nextSteps:[]};
  assert.deepEqual(validateReport({...base,mode:'compliance'}),[]);
  assert(validateReport({...base,mode:'legal-approval'}).length>0);
});
