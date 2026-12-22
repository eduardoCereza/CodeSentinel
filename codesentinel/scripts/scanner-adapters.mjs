// Normalize supported scanner JSON formats without copying raw messages, code,
// secrets, remediation text, user identities, or arbitrary external URLs.
import path from 'node:path';

export const scannerNames=['semgrep','gitleaks','trivy','osv'];
export const severityRank={critical:0,high:1,medium:2,low:3,info:4};
const knownSeverity=new Map([
  ['CRITICAL','critical'],['HIGH','high'],['ERROR','high'],['MEDIUM','medium'],
  ['MODERATE','medium'],['WARNING','medium'],['LOW','low'],['INFO','low'],
  ['INFORMATIONAL','info']
]);
const isObject=v=>v!==null&&typeof v==='object'&&!Array.isArray(v);
const list=v=>Array.isArray(v)?v:[];
const safeInt=v=>Number.isSafeInteger(v)&&v>0&&v<1_000_000_000?v:null;
const unsafeChars=/[\u0000-\u001f\u007f\u202a-\u202e\u2066-\u2069]/;
const hiddenValues=record=>[record?.Secret,record?.secret,record?.Match,record?.match]
  .filter(v=>typeof v==='string'&&v.length>=4&&v.length<=4096);
const containsHidden=(s,hidden)=>hidden.some(v=>s.includes(v));
const identifier=(v,hidden=[])=>typeof v==='string'&&/^[A-Za-z0-9_@][A-Za-z0-9_@.:/+~-]{0,159}$/.test(v)&&!containsHidden(v,hidden)?v:null;
const approvedAdvisory=v=>typeof v==='string'&&/^(?:CVE-\d{4}-\d{4,}|GHSA-[a-z0-9]{4}-[a-z0-9]{4}-[a-z0-9]{4}|(?:GO|PYSEC|RUSTSEC|OSV|MAL|GSD|RLSA|ALAS|DEBIAN|DSA|DLA|USN|SUSE|UBUNTU|CGA|SNYK|BIT|GMS)-[A-Za-z0-9-]{1,100})$/i.test(v)?v.toUpperCase():null;
const unique=items=>[...new Set(items.filter(Boolean))].sort();

export function normalizeLocation(raw,root,line,hidden=[]){
  if(typeof raw!=='string'||!raw.trim()||raw.length>800||unsafeChars.test(raw)||containsHidden(raw,hidden)) return null;
  const cleaned=raw.replace(/\\/g,'/');
  if(cleaned.startsWith('//')||cleaned.split('/').includes('..')) return null;
  if((path.win32.isAbsolute(raw)||path.posix.isAbsolute(cleaned))&&!path.isAbsolute(cleaned)) return null;
  // Reject Windows drive-relative or ADS paths, including on POSIX.
  if(/^[A-Za-z]:[^/]/.test(cleaned)||cleaned.replace(/^[A-Za-z]:\//,'').includes(':')) return null;
  const absolute=path.resolve(root,cleaned);
  const relative=path.relative(root,absolute);
  if(!relative||path.isAbsolute(relative)||relative==='..'||relative.startsWith('..'+path.sep)) return null;
  const rel=relative.split(path.sep).join('/');
  return {path:rel,line:safeInt(line)};
}

function severity(raw){
  const supplied=typeof raw==='string'?raw.toUpperCase():'';
  const level=knownSeverity.get(supplied)||'info';
  return {level,reported:knownSeverity.has(supplied)?supplied:'UNSPECIFIED',unspecified:!knownSeverity.has(supplied)};
}
function highestSeverity(raws){
  const values=raws.map(severity).filter(v=>!v.unspecified).sort((a,b)=>severityRank[a.level]-severityRank[b.level]);
  return values[0]||severity(null);
}
function ecosystem(value){
  if(typeof value!=='string') return null;
  const normalized=value.toLowerCase();
  const table={npm:'npm',yarn:'npm',pnpm:'npm',pip:'pypi',pipenv:'pypi',poetry:'pypi',pypi:'pypi',
    gomod:'go','go-module':'go',go:'go',cargo:'crates.io','crates.io':'crates.io',rust:'crates.io',
    bundler:'rubygems',gem:'rubygems',rubygems:'rubygems',maven:'maven',gradle:'maven',
    nuget:'nuget',dotnet:'nuget',composer:'packagist',packagist:'packagist',apk:'alpine',alpine:'alpine',
    debian:'debian',ubuntu:'ubuntu',hex:'hex',pub:'pub',swift:'swift'};
  if(Object.hasOwn(table,normalized)) return table[normalized];
  if(normalized.startsWith('debian:')) return identifier(normalized);
  if(normalized.startsWith('ubuntu:')) return identifier(normalized);
  return null;
}
function packageInfo(name,version,eco){
  const normalized=ecosystem(eco);
  return {name:identifier(name),version:identifier(version),ecosystem:normalized};
}

const templates={
  'code':{
    title:'Static code-analysis candidate',domain:'code-security',
    impact:'The scanner reported a pattern requiring contextual review; reachability and actual security impact are not established.',
    recommendation:'Inspect the referenced rule, call chain, trust boundaries and existing controls, then correct the root cause if applicable.',
    verification:'Review the code and add a targeted negative regression test in an authorized isolated environment.'
  },
  'secret':{
    title:'Potential exposed credential',domain:'secret-management',
    impact:'If the reported value is a valid credential, protected resources could be exposed; the import does not establish validity.',
    recommendation:'Confirm ownership without disclosing the value, replace real credentials with managed secret references, and coordinate rotation or revocation if needed.',
    verification:'Ask the credential owner to validate and rotate through approved channels; do not attempt authentication with the reported value.'
  },
  'dependency':{
    title:'Dependency advisory candidate',domain:'supply-chain',
    impact:'A scanner associated a dependency with an advisory; applicability depends on resolved version, environment and usage.',
    recommendation:'Verify the upstream advisory and resolved dependency version; select an appropriate patched or mitigated version and retest compatibility.',
    verification:'Confirm the affected version range, runtime reachability where relevant, and repeat the scan after remediation.'
  },
  'configuration':{
    title:'Configuration security candidate',domain:'configuration',
    impact:'A scanner reported a configuration concern; deployment settings and compensating controls determine its real impact.',
    recommendation:'Review the specific check and the effective configuration; enforce the minimum required privileges and safe deployment settings.',
    verification:'Validate the corrected configuration in an isolated environment without changing production systems.'
  }
};
function candidate(tool,mode,kind,id,level,location,extra={}){
  const t=templates[kind];
  return {
    title:t.title,domain:t.domain,severity:level.level,status:'suspected',confidence:'medium',
    priority:level.level==='critical'||level.level==='high'?'P1':'P2',
    severityUnspecified:level.unspecified,kind,location,
    evidence:(location?location.path+(location.line?':'+location.line:'')+' — ':'')+
      tool+' reported '+kind+' candidate '+id+'. Raw scanner content withheld; independently verify context.',
    impact:t.impact,recommendation:t.recommendation,
    verification:'Proposed, not executed: '+t.verification,
    references:[],
    sources:[{tool,mode,ruleId:id,reportedSeverity:level.reported}],
    ...extra
  };
}

export function normalizeScannerReport(tool,raw,{root,mode='imported',maxFindings=2000}={}){
  if(!scannerNames.includes(tool)) throw new Error('Unsupported scanner.');
  if(!root||!['imported','executed'].includes(mode)||!Number.isSafeInteger(maxFindings)||maxFindings<1||maxFindings>2000) throw new Error('Invalid adapter options.');
  const meta={tool,mode,status:'completed',normalized:0,malformedRows:0,omittedLocations:0,scannerErrors:0,skippedRules:0,skippedFindings:0,truncated:false};
  const findings=[];
  let visited=0;
  const malformed=()=>{meta.malformedRows++;};
  const bounded=v=>{
    if(!Array.isArray(v)) return [];
    const available=Math.max(0,10000-visited);
    const n=Math.min(v.length,available);
    visited+=n;
    if(n<v.length) meta.truncated=true;
    return v.slice(0,n);
  };
  const location=(rawPath,line,hidden)=>{
    const loc=normalizeLocation(rawPath,root,line,hidden);
    if(!loc) meta.omittedLocations++;
    return loc;
  };
  const add=f=>{
    if(findings.length>=maxFindings){meta.truncated=true;return;}
    findings.push(f);
  };
  const invalid=()=>{
    meta.status='invalid';meta.normalized=0;return {findings:[],meta};
  };

  if(tool==='semgrep'){
    if(!isObject(raw)||!Array.isArray(raw.results)) return invalid();
    meta.scannerErrors=list(raw.errors).length;
    meta.skippedRules=list(raw.skipped_rules).length;
    for(const row of bounded(raw.results)){
      if(!isObject(row)||!isObject(row.extra)){malformed();continue;}
      if(row.extra.is_ignored===true){meta.skippedFindings++;continue;}
      const id=identifier(row.check_id);
      if(!id){malformed();continue;}
      const loc=location(row.path,row.start?.line,[]);
      add(candidate(tool,mode,'code',id,severity(row.extra.severity),loc));
    }
  } else if(tool==='gitleaks'){
    if(!Array.isArray(raw)) return invalid();
    for(const row of bounded(raw)){
      if(!isObject(row)){malformed();continue;}
      const hidden=hiddenValues(row), id=identifier(row.RuleID,hidden);
      if(!id){malformed();continue;}
      const loc=location(row.File,row.StartLine,hidden);
      // Gitleaks has no native severity field in its standard report. This is
      // the CodeSentinel triage estimate rather than an upstream score.
      const f=candidate(tool,mode,'secret',id,{level:'high',reported:'UNSPECIFIED',unspecified:true},loc);
      f.priority='P1';f.severityBasis='codesentinel-potential-impact';
      add(f);
    }
  } else if(tool==='trivy'){
    if(!isObject(raw)||!Array.isArray(raw.Results)) return invalid();
    for(const result of bounded(raw.Results)){
      if(!isObject(result)){malformed();continue;}
      for(const key of ['Vulnerabilities','Misconfigurations','Secrets']){
        if(result[key]!==undefined&&result[key]!==null&&!Array.isArray(result[key])) malformed();
        for(const row of bounded(result[key])){
          if(!isObject(row)){malformed();continue;}
          if(key==='Vulnerabilities'){
            const id=approvedAdvisory(row.VulnerabilityID)||identifier(row.VulnerabilityID);
            const pkg=packageInfo(row.PkgName,row.InstalledVersion,result.Type);
            if(!id||!pkg.name||!pkg.version){malformed();continue;}
            const aliases=unique([approvedAdvisory(id),...list(row.VendorIDs).slice(0,100).map(approvedAdvisory)]);
            const fix=identifier(row.FixedVersion);
            const loc=location(result.Target,null,[]);
            add(candidate(tool,mode,'dependency',id,severity(row.Severity),loc,{package:pkg,advisoryIds:aliases,fixedVersions:fix?[fix]:[]}));
          }else if(key==='Misconfigurations'){
            if(typeof row.Status==='string'&&['PASS','SKIP','EXCEPTION'].includes(row.Status.toUpperCase())){meta.skippedFindings++;continue;}
            const id=identifier(row.ID)||identifier(row.AVDID);
            if(!id){malformed();continue;}
            const loc=location(result.Target,row.CauseMetadata?.StartLine,[]);
            add(candidate(tool,mode,'configuration',id,severity(row.Severity),loc));
          }else{
            const hidden=hiddenValues(row),id=identifier(row.RuleID,hidden);
            if(!id){malformed();continue;}
            const loc=location(result.Target,row.StartLine,hidden);
            add(candidate(tool,mode,'secret',id,severity(row.Severity),loc));
          }
        }
      }
    }
  }else{
    if(!isObject(raw)||!Array.isArray(raw.results)) return invalid();
    for(const result of bounded(raw.results)){
      if(!isObject(result)||!Array.isArray(result.packages)){malformed();continue;}
      for(const entry of bounded(result.packages)){
        if(!isObject(entry)||!isObject(entry.package)){malformed();continue;}
        if(entry.vulnerabilities===undefined||entry.vulnerabilities===null) continue;
        if(!Array.isArray(entry.vulnerabilities)){malformed();continue;}
        const pkg=packageInfo(entry.package.name,entry.package.version,entry.package.ecosystem);
        if(!pkg.name||!pkg.version){malformed();continue;}
        const groupsById=new Map();
        for(const group of bounded(entry.groups)){
          const members=unique(list(group?.ids).slice(0,100).map(approvedAdvisory));
          for(const member of members){
            if(!groupsById.has(member))groupsById.set(member,new Set());
            const related=groupsById.get(member);
            for(const alias of members){if(related.size>=100){meta.truncated=true;break;}related.add(alias);}
          }
        }
        for(const vuln of bounded(entry.vulnerabilities)){
          const id=approvedAdvisory(vuln?.id)||identifier(vuln?.id);
          if(!id){malformed();continue;}
          const aliases=new Set(unique([approvedAdvisory(id),...list(vuln.aliases).slice(0,100).map(approvedAdvisory)]));
          for(const member of [...aliases]) for(const alias of groupsById.get(member)||[]){if(aliases.size>=200){meta.truncated=true;break;}aliases.add(alias);}
          const levels=[vuln.database_specific?.severity,...list(vuln.affected).slice(0,100).map(a=>a?.database_specific?.severity)];
          const loc=location(result.source?.path,null,[]);
          // Do not calculate CVSS or assume affected-range fixes from incomplete OSV metadata.
          add(candidate(tool,mode,'dependency',id,highestSeverity(levels),loc,{package:pkg,advisoryIds:unique([...aliases]),fixedVersions:[]}));
        }
      }
    }
  }
  meta.normalized=findings.length;
  if(meta.scannerErrors||meta.skippedRules||meta.malformedRows||meta.omittedLocations||meta.truncated) meta.status='partial';
  return {findings,meta};
}

function canonicalPackageName(pkg){
  if(pkg.ecosystem==='pypi') return pkg.name.toLowerCase().replace(/[-_.]+/g,'-');
  if(['npm','nuget'].includes(pkg.ecosystem)) return pkg.name.toLowerCase();
  return pkg.name;
}
export function consolidateFindings(findings){
  // Only correlate dependency findings with a matching manifest, normalized
  // ecosystem, package, installed version and intersecting advisory aliases.
  // Do not merge secrets or unrelated code matches based on line alone.
  const parents=findings.map((_,i)=>i);
  function find(i){while(parents[i]!==i){parents[i]=parents[parents[i]];i=parents[i];}return i;}
  function union(a,b){a=find(a);b=find(b);if(a!==b)parents[Math.max(a,b)]=Math.min(a,b);}
  const byAlias=new Map();
  findings.forEach((f,i)=>{
    const pkg=f.package;
    if(f.kind!=='dependency'||!f.location?.path||!pkg?.name||!pkg.version||!pkg.ecosystem||!f.advisoryIds?.length) return;
    const scope=JSON.stringify([f.location.path,pkg.ecosystem,canonicalPackageName(pkg),pkg.version]);
    for(const alias of f.advisoryIds){
      const k=scope+'|'+alias;
      if(byAlias.has(k)) union(i,byAlias.get(k)); else byAlias.set(k,i);
    }
  });
  const groups=new Map();
  findings.forEach((f,i)=>{const key=find(i);if(!groups.has(key))groups.set(key,[]);groups.get(key).push(f);});
  const merged=[];
  for(const group of groups.values()){
    if(group.length===1){merged.push({...group[0]});continue;}
    const best=[...group].sort((a,b)=>severityRank[a.severity]-severityRank[b.severity])[0];
    const sourceMap=new Map();
    for(const f of group) for(const s of f.sources||[]) sourceMap.set(JSON.stringify(s),s);
    merged.push({...best,
      sources:[...sourceMap.values()],
      advisoryIds:unique(group.flatMap(f=>f.advisoryIds||[])),
      fixedVersions:unique(group.flatMap(f=>f.fixedVersions||[])),
      evidence:best.location.path+' — multiple scanner records identify the same package/version and overlapping advisory identifiers. Raw content withheld; independently verify applicability.',
      severityUnspecified:group.every(f=>f.severityUnspecified===true),
      correlatedRecords:group.length
    });
  }
  return {findings:merged,mergedRecords:findings.length-merged.length};
}

