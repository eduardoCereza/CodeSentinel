#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import {pathToFileURL} from 'node:url';
import {getFeatures,parseProfile,applicability,scopeConflict} from './project-profile.mjs';

const catalog=JSON.parse(fs.readFileSync(new URL('../references/hardening-catalog.json',import.meta.url),'utf8'));
export const MAX_ASSESSMENT_BYTES=256*1024;
const statuses=['verified','partial','missing','unknown','not-applicable'];
const priorities=['P0','P1','P2','P3'];
const byId=new Map(catalog.controls.map(c=>[c.id,c]));
const object=v=>v!==null && typeof v==='object' && !Array.isArray(v);
const text=v=>typeof v==='string' && v.trim().length>0 && v.length<=2000;
const own=(obj,key)=>Object.hasOwn(obj,key);
const onlyKeys=(obj,keys)=>Object.keys(obj).every(key=>keys.includes(key));

export function getCatalog(){return structuredClone(catalog);}
export function assessmentTemplate(){
  return {schemaVersion:'1.0',projectProfile:{},controls:catalog.controls.map(c=>({id:c.id,status:'unknown'}))};
}

// This validates an assessor's declarations, not the target system or the truth of evidence.
export function buildPlan(assessment){
  if(!object(assessment)||!onlyKeys(assessment,['schemaVersion','controls','projectProfile'])||assessment.schemaVersion!=='1.0'||!Array.isArray(assessment.controls)){
    throw new Error('Expected schemaVersion 1.0 and controls array.');
  }
  const profile=parseProfile(assessment.projectProfile);
  if(assessment.controls.length>catalog.controls.length) throw new Error('Too many control assessments.');
  const supplied=new Map();
  for(const [index,row] of assessment.controls.entries()){
    const label='controls['+index+']';
    if(!object(row)||!onlyKeys(row,['id','status','evidence','priority','priorityReason'])) throw new Error(label+' has invalid fields.');
    if(!byId.has(row.id)) throw new Error(label+' has unknown control ID.');
    if(supplied.has(row.id)) throw new Error(label+' duplicates a control.');
    if(!statuses.includes(row.status)) throw new Error(label+' has invalid status.');
    if(row.status!=='unknown'&&!text(row.evidence)) throw new Error(label+' requires sanitized evidence or an applicability rationale.');
    if(own(row,'evidence')&&!text(row.evidence)) throw new Error(label+' has invalid evidence.');
    if(own(row,'priority')){
      if(!['partial','missing'].includes(row.status)||!priorities.includes(row.priority)||!text(row.priorityReason)){
        throw new Error(label+' priority override requires an actionable status, valid priority and reason.');
      }
    }else if(own(row,'priorityReason')) throw new Error(label+' priority reason requires an override.');
    supplied.set(row.id,row);
  }

  const counts=Object.fromEntries(statuses.map(s=>[s,0]));
  const actions=[],review=[],reportedVerified=[],reportedNotApplicable=[],scopeExclusions=[],scopeConflicts=[];
  for(const control of catalog.controls){
    const row=supplied.get(control.id)??{status:'unknown'};
    counts[row.status]++;
    const app=applicability(control,profile);
    const base={id:control.id,domain:control.domain,title:control.title,reportedStatus:row.status,applicability:app};
    if(scopeConflict(row.status,app)){
      scopeConflicts.push({...base,appliesWhen:control.appliesWhen,reason:'Resolve the assessor status and capability inventory before planning a change.'});
      continue;
    }
    if(row.status==='unknown'){
      if(app==='not-applicable-candidate') scopeExclusions.push({...base,appliesWhen:control.appliesWhen,reason:'Declared absent capabilities; confirm scope before a final exclusion.'});
      else review.push({...base,appliesWhen:control.appliesWhen,verification:control.verification});
    }else if(row.status==='verified'){
      reportedVerified.push(base);
    }else if(row.status==='not-applicable'){
      reportedNotApplicable.push(base);
    }else{
      actions.push({...base,priority:row.priority??control.priority,prioritySource:own(row,'priority')?'assessor':'catalog-default',
        implementation:control.implementation,verification:control.verification,boundary:control.boundary,
        authorization:'Explicitly authorize the scoped edits; separately approve tests and operational or external side effects.'});
    }
  }
  actions.sort((a,b)=>priorities.indexOf(a.priority)-priorities.indexOf(b.priority)||a.id.localeCompare(b.id));
  return {
    schemaVersion:'1.0',catalogVersion:catalog.catalogVersion,mode:'plan',
    assessmentType:'assessor-declared',totalControls:catalog.controls.length,
    suppliedControls:supplied.size,counts,actions,review,reportedVerified,reportedNotApplicable,scopeExclusions,scopeConflicts,
    releaseReview:{status:'not-determined',urgentOpenControls:actions.filter(a=>['P0','P1'].includes(a.priority)).map(a=>a.id),unassessedControls:counts.unknown,scopeConflicts:scopeConflicts.length,reviewCandidates:review.length},
    limitations:[
      'No target source, runtime, deployment or evidence was independently verified by this planner.',
      'Omitted controls are unknown, not missing; reported verification and applicability are assessor declarations.',
      'Profile hints are based on declared capabilities, not independent discovery; exclusions are candidates and conflicting declarations require review.',
      'Catalog priorities are defaults for planning, not vulnerability severity ratings.',
      'No changes or tests were executed. This output is not a release approval, ASVS assessment or compliance certification.'
    ]
  };
}

function readAssessment(filename){
  // Read only the explicitly supplied assessment, limited even if the file grows.
  const initial=fs.lstatSync(filename);
  if(!initial.isFile()||initial.isSymbolicLink()||initial.size>MAX_ASSESSMENT_BYTES) throw new Error('Assessment must be a bounded regular JSON file.');
  const fd=fs.openSync(filename,'r');
  try{
    const info=fs.fstatSync(fd);
    if(!info.isFile()||info.size>MAX_ASSESSMENT_BYTES) throw new Error('Assessment must be a bounded regular JSON file.');
    const buffer=Buffer.alloc(MAX_ASSESSMENT_BYTES+1);
    let total=0;
    while(total<buffer.length){
      const n=fs.readSync(fd,buffer,total,buffer.length-total,null);
      if(n===0) break;
      total+=n;
    }
    if(total>MAX_ASSESSMENT_BYTES) throw new Error('Assessment exceeds size limit.');
    let parsed;
    try{parsed=JSON.parse(buffer.toString('utf8',0,total).replace(/^\uFEFF/,''));}
    catch{throw new Error('Assessment contains invalid JSON.');}
    return parsed;
  }finally{fs.closeSync(fd);}
}

if(process.argv[1]&&import.meta.url===pathToFileURL(path.resolve(process.argv[1])).href){
  try{
    if(process.argv.length!==3) throw new Error('Usage: node hardening-plan.mjs --catalog | --features | --template | <assessment.json>');
    const arg=process.argv[2];
    if(arg==='--catalog') console.log(JSON.stringify(getCatalog(),null,2));
    else if(arg==='--features') console.log(JSON.stringify(getFeatures(),null,2));
    else if(arg==='--template') console.log(JSON.stringify(assessmentTemplate(),null,2));
    else if(arg.startsWith('-')) throw new Error('Unknown option.');
    else {
      let assessment;
      try{assessment=readAssessment(arg);}
      catch(error){throw new Error(error.code?'Unable to read the assessment file.':error.message);}
      console.log(JSON.stringify(buildPlan(assessment),null,2));
    }
  }catch(error){console.error(error.message);process.exitCode=1;}
}
