// Custom Node.js test reporter. It deliberately emits numeric summaries
// and explicit CASE IDs only; project stdout, failure messages and titles are withheld.
import {caseIds,combineCases} from './qa-reports.mjs';

export default async function* report(source){
  let summary=null,records=[],truncated=false;
  for await(const event of source){
    if(event.type==='test:summary'&&event.data?.file===undefined)summary=event.data;
    if(event.type!=='test:pass'&&event.type!=='test:fail')continue;
    const data=event.data||{};
    if(data.details?.type==='suite')continue;
    const status=data.skip||data.todo?'skipped':event.type==='test:fail'?'failed':'passed';
    for(const id of caseIds(data.name)){
      if(records.length>=10000){truncated=true;break;}
      records.push({id,status});
    }
  }
  if(!summary)return;
  const cases=combineCases(records);
  const c=summary.counts||{};
  yield JSON.stringify({format:'codesentinel-node-test-v1',counts:{
    tests:c.tests,passed:c.passed,failed:c.failed,skipped:c.skipped,todo:c.todo,cancelled:c.cancelled
  },success:summary.success,caseResults:cases.records,truncated:truncated||cases.truncated})+'\n';
}

