#!/usr/bin/env node
import fs from 'node:fs';
import path from 'node:path';
import { pathToFileURL } from 'node:url';

const nonempty = v => typeof v === 'string' && v.trim().length > 0;
const object = v => v !== null && typeof v === 'object' && !Array.isArray(v);
const enumCheck = (v, values) => values.includes(v);
const stringList = v => Array.isArray(v) && v.every(nonempty);

export function validateReport(report) {
  const errors=[];
  const expect=(ok,label)=>{if(!ok) errors.push(label);};
  if (!object(report)) return ['report must be a JSON object'];
  expect(report.schemaVersion === '1.0','schemaVersion must be 1.0');
  expect(nonempty(report.scope),'scope must be nonempty');
  expect(enumCheck(report.mode,['audit','focused','plan','remediation','harden','compliance','verification','release-review']),'mode is invalid');
  expect(stringList(report.limitations),'limitations must be an array of nonempty strings');
  expect(stringList(report.nextSteps),'nextSteps must be an array of nonempty strings');
  if (!Array.isArray(report.findings)) errors.push('findings must be an array');
  else {
    const ids=new Set();
    for (const [i,f] of report.findings.entries()) {
      const label='findings['+i+']';
      if (!object(f)) {errors.push(label+' must be an object');continue;}
      expect(typeof f.id === 'string' && /^CS-\d{3,}$/.test(f.id), label+'.id is invalid');
      if (ids.has(f.id)) errors.push(label+'.id is duplicated');
      ids.add(f.id);
      for (const field of ['title','domain','evidence','impact','recommendation','verification']) expect(nonempty(f[field]),label+'.'+field+' must be nonempty');
      expect(enumCheck(f.severity,['critical','high','medium','low','info']), label+'.severity is invalid');
      expect(enumCheck(f.status,['confirmed','suspected','informational']), label+'.status is invalid');
      expect(enumCheck(f.confidence,['high','medium','low']), label+'.confidence is invalid');
      expect(enumCheck(f.priority,['P0','P1','P2','P3']), label+'.priority is invalid');
      expect(stringList(f.references), label+'.references must be an array of nonempty strings');
      if (f.status==='confirmed' && f.confidence==='low') errors.push(label+' cannot be confirmed with low confidence');
      if (f.status==='informational' && f.severity!=='info') errors.push(label+' informational findings must have info severity');
    }
  }
  if (!Array.isArray(report.tests)) errors.push('tests must be an array');
  else for (const [i,t] of report.tests.entries()) {
    const label='tests['+i+']';
    if (!object(t)) {errors.push(label+' must be an object');continue;}
    expect(nonempty(t.name),label+'.name must be nonempty');
    expect(enumCheck(t.status,['passed','failed','not-run','blocked']),label+'.status is invalid');
    expect(nonempty(t.details),label+'.details must be nonempty');
  }
  return errors;
}

if (process.argv[1] && import.meta.url === pathToFileURL(path.resolve(process.argv[1])).href) {
  try {
    if (process.argv.length!==3) throw new Error('Usage: node validate-report.mjs <report.json>');
    const report=JSON.parse(fs.readFileSync(process.argv[2],'utf8').replace(/^\uFEFF/,''));
    const errors=validateReport(report);
    if (errors.length) {console.error(errors.join('\n')); process.exitCode=1;}
    else console.log('Report structure valid. This does not verify security claims.');
  } catch (error) {console.error(error.message);process.exitCode=1;}
}

