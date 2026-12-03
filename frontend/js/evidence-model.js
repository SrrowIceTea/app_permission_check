// UI classification mirrors mobile/analyze/read_semantics.py, including legacy and live bundles.
export function collectionState(record){
 if(['denied','error'].includes(record.outcome))return record.outcome;
 if(['obtained','empty','call_only'].includes(record.outcome))return record.outcome;
 if(record.outcome!=='ok')return 'unknown';
 const explicit=record.collection_state;if(['unknown','call_only'].includes(explicit))return explicit;
 let positive=explicit==='obtained',empty=explicit==='empty';
 if(typeof record.non_empty==='boolean'){positive ||= record.non_empty;empty ||= !record.non_empty;}
 for(const key of ['count','value_count','value_len']){const value=record[key];if(typeof value==='number'&&Number.isFinite(value)){positive ||= value>0;empty ||= value===0;}}
 positive ||= Boolean(record.value_hash);
 if(positive&&empty)return 'unknown';return positive?'obtained':empty?'empty':'unknown';
}
export function formatGap(gap){
 if(gap&&typeof gap==='object')return gap.detail||gap.message||JSON.stringify(gap);
 return String(gap??'');
}
export function evidenceGaps(data){
 const combined=[...(Array.isArray(data.bundle?.gaps)?data.bundle.gaps:[]),...(Array.isArray(data.gaps)?data.gaps:[])];
 const out=[],seen=new Set();
 for(const g of combined){
  const key=g&&typeof g==='object'?JSON.stringify(g):String(g);
  if(seen.has(key))continue;
  seen.add(key);
  out.push(g);
 }
 return out;
}
