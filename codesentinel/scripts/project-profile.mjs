import fs from 'node:fs';

const definitions=JSON.parse(fs.readFileSync(new URL('../references/project-features.json',import.meta.url),'utf8'));
const object=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const text=v=>typeof v==='string'&&v.trim().length>0&&v.length<=2000;
export function getFeatures(){return structuredClone(definitions);}

// Never infer absence from missing files, an omitted feature, a project label or a static scan.
export function parseProfile(raw){
  if(raw===undefined) return new Map();
  if(!object(raw)) throw new Error('projectProfile must be an object.');
  if(Object.keys(raw).length>Object.keys(definitions.features).length) throw new Error('Too many project features.');
  const result=new Map();
  for(const [index,[key,value]] of Object.entries(raw).entries()){
    const label='projectProfile entry '+index;
    if(!Object.hasOwn(definitions.features,key)) throw new Error(label+' has unknown feature.');
    if(!object(value)||!Object.keys(value).every(k=>['state','evidence'].includes(k))||!['present','absent','unknown'].includes(value.state)){
      throw new Error(label+' has invalid fields or state.');
    }
    if((value.state!=='unknown'||Object.hasOwn(value,'evidence'))&&!text(value.evidence)){
      throw new Error(label+' requires sanitized evidence for a known feature state.');
    }
    result.set(key,value.state);
  }
  return result;
}

// OR-of-AND clauses. Empty list = review universally; absence is a candidate,
// not a material legal or technical applicability determination.
export function applicability(control,profile){
  if(!Array.isArray(control.appliesIf)) throw new Error('Invalid catalog applicability rule.');
  if(control.appliesIf.length===0) return 'always-review';
  let unknown=false, present=false;
  for(const clause of control.appliesIf){
    if(!Array.isArray(clause)||!clause.length||clause.some(key=>!Object.hasOwn(definitions.features,key))) throw new Error('Invalid catalog feature clause.');
    const states=clause.map(key=>profile.get(key)??'unknown');
    if(states.every(s=>s==='present')) present=true;
    else if(!states.includes('absent')) unknown=true;
  }
  return present?'applicable-candidate':unknown?'undetermined':'not-applicable-candidate';
}

export function scopeConflict(status,app){
  return (app==='not-applicable-candidate'&&['verified','supported','missing','gap','partial'].includes(status))||
    (['applicable-candidate','always-review'].includes(app)&&status==='not-applicable');
}
