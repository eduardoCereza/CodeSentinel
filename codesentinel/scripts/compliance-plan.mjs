#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {getFeatures,parseProfile,applicability,scopeConflict} from './project-profile.mjs';

const catalog=JSON.parse(fs.readFileSync(new URL('../references/compliance-catalog-br.json',import.meta.url),'utf8'));
export const MAX_ASSESSMENT_BYTES=256*1024;
const statuses=['supported','partial','gap','unknown','not-applicable'];
const priorities=['P0','P1','P2','P3'];
const types=['technical','documentary','operational'];
const byId=new Map(catalog.controls.map(c=>[c.id,c]));
const obj=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const txt=v=>typeof v==='string'&&v.trim().length>0&&v.length<=2000;
const keys=(o,allowed)=>Object.keys(o).every(k=>allowed.includes(k));
const own=(o,k)=>Object.hasOwn(o,k);

export function getComplianceCatalog(){return structuredClone(catalog);}
export function complianceTemplate(){
  return {schemaVersion:'1.0',jurisdiction:'BR',projectProfile:{},controls:catalog.controls.map(c=>({id:c.id,status:'unknown'}))};
}

// Assessor declarations only. This helper does not read code, legal documents,
// actual user records, external services or evidence; it never approves compliance.
export function buildCompliancePlan(input){
  if(!obj(input)||!keys(input,['schemaVersion','jurisdiction','projectProfile','controls'])||
      input.schemaVersion!=='1.0'||input.jurisdiction!=='BR'||!Array.isArray(input.controls)){
    throw new Error('Expected schemaVersion 1.0, explicit BR jurisdiction and controls array.');
  }
  const profile=parseProfile(input.projectProfile);
  if(input.controls.length>catalog.controls.length) throw new Error('Too many control assessments.');
  const supplied=new Map();
  for(const [i,r] of input.controls.entries()){
    const label='controls['+i+']';
    if(!obj(r)||!keys(r,['id','status','evidence','rationale','priority','priorityReason'])) throw new Error(label+' has invalid fields.');
    if(!byId.has(r.id)) throw new Error(label+' has unknown control ID.');
    if(supplied.has(r.id)) throw new Error(label+' duplicates a control.');
    if(!statuses.includes(r.status)) throw new Error(label+' has invalid status.');
    const evidence=r.evidence??{};
    if(own(r,'evidence')&&(!obj(r.evidence)||!keys(r.evidence,types)||!Object.keys(r.evidence).length||!Object.values(r.evidence).every(txt))){
      throw new Error(label+' has invalid evidence categories or text.');
    }
    if(['supported','partial','gap'].includes(r.status)&&!Object.keys(evidence).length) throw new Error(label+' requires sanitized evidence.');
    if(r.status==='supported'&&!byId.get(r.id).requiredEvidence.every(t=>own(evidence,t))) throw new Error(label+' requires all specified evidence categories for supported status.');
    if(r.status==='not-applicable'&&!txt(r.rationale)) throw new Error(label+' requires an applicability rationale.');
    if(own(r,'rationale')&&!txt(r.rationale)) throw new Error(label+' has invalid rationale.');
    if(own(r,'priority')){
      if(!['partial','gap'].includes(r.status)||!priorities.includes(r.priority)||!txt(r.priorityReason)) throw new Error(label+' priority override requires an actionable status, valid priority and reason.');
    }else if(own(r,'priorityReason')) throw new Error(label+' priority reason requires an override.');
    supplied.set(r.id,r);
  }

  const counts=Object.fromEntries(statuses.map(s=>[s,0]));
  const actions=[],review=[],scopeExclusions=[],scopeConflicts=[],reportedSupported=[],reportedNotApplicable=[];
  for(const c of catalog.controls){
    const r=supplied.get(c.id)??{status:'unknown'};
    counts[r.status]++;
    const app=applicability(c,profile);
    const available=types.filter(t=>own(r.evidence??{},t));
    const base={id:c.id,domain:c.domain,title:c.title,kind:c.kind,reportedStatus:r.status,applicability:app,
      references:c.refs,reviewOwners:c.reviewOwners,requiredEvidence:c.requiredEvidence,
      providedEvidenceCategories:available,missingEvidenceCategories:c.requiredEvidence.filter(t=>!available.includes(t))};
    if(scopeConflict(r.status,app)){
      scopeConflicts.push({...base,appliesWhen:c.appliesWhen,reason:'Resolve contradictory assessor status and feature profile before changing the project.'});
    }else if(r.status==='unknown'){
      if(app==='not-applicable-candidate') scopeExclusions.push({...base,appliesWhen:c.appliesWhen,reason:'Declared absent capabilities; confirm applicability with the responsible reviewer.'});
      else review.push({...base,appliesWhen:c.appliesWhen,verification:c.verification});
    }else if(r.status==='not-applicable') reportedNotApplicable.push(base);
    else if(r.status==='supported') reportedSupported.push(base);
    else actions.push({...base,priority:r.priority??c.priority,prioritySource:own(r,'priority')?'assessor':'catalog-default',
      implementation:c.implementation,verification:c.verification,
      authorization:'Scope and authorize technical edits separately; applicable policies, legal decisions and operational effects require responsible human review and approval.'});
  }
  actions.sort((a,b)=>priorities.indexOf(a.priority)-priorities.indexOf(b.priority)||a.id.localeCompare(b.id));
  return {
    schemaVersion:'1.0',catalogVersion:catalog.catalogVersion,jurisdiction:'BR',mode:'compliance',assessmentType:'assessor-declared',
    totalControls:catalog.controls.length,suppliedControls:supplied.size,counts,actions,review,scopeExclusions,scopeConflicts,reportedSupported,reportedNotApplicable,
    legalDetermination:'not-determined',releaseReview:'not-determined',
    limitations:[
      'The catalogue is a selective review aid, not legal advice, an exhaustive legal crosswalk or a certification.',
      'No code, evidence, contracts or legal applicability were independently verified. Supported reflects assessor declarations for the listed evidence categories only.',
      'Feature hints and exclusions are candidates. Missing evidence does not prove a legal violation; absent features need a reason and conflicting scopes must be reviewed.',
      'Verify current official sources and applicable sector/jurisdiction rules with responsible reviewers. No policies, notifications, payments, live data changes, tests or releases were performed.'
    ]
  };
}

function readAssessment(filename){
  const info=fs.lstatSync(filename);
  if(!info.isFile()||info.isSymbolicLink()||info.size>MAX_ASSESSMENT_BYTES) throw new Error('Assessment must be a bounded regular JSON file.');
  const fd=fs.openSync(filename,'r');
  try{
    const stat=fs.fstatSync(fd);
    if(!stat.isFile()||stat.size>MAX_ASSESSMENT_BYTES) throw new Error('Assessment must be a bounded regular JSON file.');
    const bytes=Buffer.alloc(MAX_ASSESSMENT_BYTES+1);
    let size=0;
    while(size<bytes.length){
      const n=fs.readSync(fd,bytes,size,bytes.length-size,null);
      if(n===0) break;
      size+=n;
    }
    if(size>MAX_ASSESSMENT_BYTES) throw new Error('Assessment exceeds size limit.');
    try{return JSON.parse(bytes.toString('utf8',0,size).replace(/^\uFEFF/,''));}
    catch{throw new Error('Assessment contains invalid JSON.');}
  }finally{fs.closeSync(fd);}
}

if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href){
  try{
    if(process.argv.length!==3) throw new Error('Usage: node compliance-plan.mjs --catalog | --features | --template | <assessment.json>');
    const arg=process.argv[2];
    if(arg==='--catalog') console.log(JSON.stringify(getComplianceCatalog(),null,2));
    else if(arg==='--features') console.log(JSON.stringify(getFeatures(),null,2));
    else if(arg==='--template') console.log(JSON.stringify(complianceTemplate(),null,2));
    else if(arg.startsWith('-')) throw new Error('Unknown option.');
    else{
      let input;
      try{input=readAssessment(arg);}
      catch(error){throw new Error(error.code?'Unable to read the assessment file.':error.message);}
      console.log(JSON.stringify(buildCompliancePlan(input),null,2));
    }
  }catch(error){console.error(error.message);process.exitCode=1;}
}
