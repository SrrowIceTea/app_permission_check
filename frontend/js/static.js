import {get} from './api.js';
import {state,selectedTask} from './state.js';
import {h,icon,button,badge,header,empty,panel,metric,keyvalues,json,safeList,table} from './ui.js';
import {chooseApk} from './tasks.js';
import {renderSource} from './source.js';
export async function renderStatic(){
 const task=selectedTask();const root=h('div',{},header('STATIC ANALYSIS','静态发现','基于 MOB 规则库对 APK 权限声明、DEX 敏感 API 调用与隐私配置进行全面检测。'));
 if(!task){root.append(panel('等待选择 APK',null,empty('还没有可分析的任务','回到总览上传 APK，或选择一个已有任务。','scan',button('上传 APK',chooseApk,'primary','upload'))));return root;}
 const data=await get(`/api/tasks/${task.id}/static`);
 if(!data.available){root.append(panel('静态结果尚不可用',null,empty('没有静态产物',data.reason||task.stages?.static?.reason||'此任务尚未完成 APK 静态分析。','scan')));return root;}
 const findings=safeList(data.findings);const high=findings.filter(f=>['high','critical'].includes(f.severity)).length;
 const decState=task.stages?.decompile?.state||'not_requested';
 const decLabel={done:'已就绪',partial:'部分就绪',running:'反编译中',queued:'排队中',failed:'失败',blocked:'未就绪'}[decState]||'等待中';
 root.append(h('div',{class:'summary-strip'},
  h('div',{class:'summary-item'},h('label',{},'规则命中'),h('strong',{},findings.length),h('small',{},'静态隐私风险线索')),
  h('div',{class:'summary-item'},h('label',{},'高风险项'),h('strong',{},high),h('small',{},'高危 / 严重权限与 API')),
  h('div',{class:'summary-item'},h('label',{},'规则覆盖'),h('strong',{},data.rules_evaluated==null?'—':`${data.rules_evaluated} / ${data.rules_loaded??'—'}`),h('small',{},'MOB 移动端规则库')),
  h('div',{class:'summary-item'},h('label',{},'源码反编译'),h('strong',{},decLabel),h('small',{},'后台自动 JADX 反编译'))));
 const list=h('div',{class:'finding-list'});const detail=h('section',{class:'panel detail'},empty('选择一条发现','点击左侧规则项查看详细证据与法规依据。','scan'));
 let query='',severity='all',selection=-1;
 function choose(f,index){selection=index;draw();detail.replaceChildren(h('h3',{},f.rule_id||'规则发现'),badge(f.severity||'medium'),keyvalues([
  ['规则类型',f.rule_type||f.type],['风险级别',f.severity],['数据类型',f.data_type||f.data_type_key||f.condition?.data_type],['证据类型',f.evidence_kind||f.evidence_strength],['规则说明',f.note||f.description],['法规依据',safeList(f.basis_refs).map(r=>`${r.title||r.doc||'依据'} · ${r.clause||'未提供条款'}`).join('； ')],['关联事件',f.event_ids]]),h('details',{},h('summary',{},'查看原始规则 JSON'),json(f)));}
 function draw(){
  const filtered=findings.map((f,i)=>({f,i})).filter(({f})=>(severity==='all'||f.severity===severity)&&JSON.stringify(f).toLowerCase().includes(query.toLowerCase()));
  list.replaceChildren(filtered.length?table(['规则 / 信号','风险','类型',''],filtered,({f,i})=>h('tr',{class:i===selection?'selected':''},h('td',{},h('button',{class:'row-link rule-id',onclick:()=>choose(f,i)},f.rule_id||'未命名规则'),h('span',{class:'subtext'},f.note||f.rule_type||f.type||'静态线索')),h('td',{},badge(f.severity||'unknown')),h('td',{},badge('neutral',f.rule_type||f.type||'static')),h('td',{},button('详情',()=>choose(f,i),'ghost','arrow')))):empty(query||severity!=='all'?'没有匹配的发现':'本次扫描无规则命中','当前筛选条件下无匹配项。','scan'));
 }
 const toolbar=h('div',{class:'toolbar'},h('label',{class:'search-input'},icon('search'),h('input',{type:'search',placeholder:'搜索规则、数据类型或信号','aria-label':'搜索静态发现',oninput:e=>{query=e.target.value;draw();}})),h('select',{class:'filter','aria-label':'筛选风险等级',onchange:e=>{severity=e.target.value;draw();}},[['all','全部风险'],['critical','严重'],['high','高风险'],['medium','中风险'],['low','低风险']].map(([v,l])=>h('option',{value:v},l))));
 draw();const listPanel=panel('规则发现',`${findings.length} 条命中 · 支持关键字检索与风险筛选`,h('div',{},toolbar,list));root.append(h('div',{class:'split-detail'},listPanel,detail));
 const gaps=safeList(data.gaps);
 root.append(h('div',{class:'section-gap'},await renderSource(task)));
 if(gaps.length)root.append(h('div',{class:'section-gap'},panel('扫描日志与缺口',null,h('div',{class:'panel-body'},h('ul',{class:'gaps'},gaps.map(g=>h('li',{},typeof g==='object'?(g.detail||g.message||JSON.stringify(g)):g)))))));
 return root;
}
