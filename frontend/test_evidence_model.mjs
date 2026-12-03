import assert from 'node:assert/strict';
import {collectionState,evidenceGaps} from './js/evidence-model.js';
const cases=[
 [{outcome:'ok'},'unknown'],[{outcome:'ok',count:0},'empty'],
 [{outcome:'ok',count:2},'obtained'],[{outcome:'ok',value_hash:'hash'},'obtained'],
 [{outcome:'ok',non_empty:false},'empty'],
 [{outcome:'ok',count:0,value_hash:'hash'},'unknown'],
 [{outcome:'denied',collection_state:'obtained',count:5},'denied'],
 [{outcome:'error',non_empty:true},'error'],
 [{outcome:'ok',collection_state:'call_only',value_hash:'hash'},'call_only'],
 [{outcome:'ok',collection_state:'unknown',count:3},'unknown'],
 [{outcome:'ok',collection_state:'empty',non_empty:true},'unknown'],
 [{outcome:'ok',value_count:true},'unknown'],
 [{outcome:'obtained',value_count:1},'obtained'],
 [{outcome:'empty',value_count:0},'empty'],
 [{outcome:'call_only'},'call_only'],
];
for(const [value,expected] of cases)assert.equal(collectionState(value),expected);
assert.deepEqual(evidenceGaps({bundle:{gaps:['A',{kind:'x',detail:'d'}]},gaps:['A','B',{kind:'x',detail:'d'}]}),['A',{kind:'x',detail:'d'},'B']);
console.log(`PASS ${cases.length+1} evidence presentation assertions (synthetic fixtures, no device).`);
