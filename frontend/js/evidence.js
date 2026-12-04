import {get} from './api.js';
import {selectedTask} from './state.js';
import {h,badge,header,empty,panel,keyvalues,json,safeList,segmentedControl,openLightbox,date,icon} from './ui.js';
import {collectionState,evidenceGaps,formatGap} from './evidence-model.js';

function readState(read){return collectionState(read);}

function readCard(read){
 return h('div',{class:'evidence-item'},
  h('div',{class:'evidence-title'},
   h('strong',{},`${read.evidence_id||'—'} · ${read.data_type||read.api||'敏感读取'}`),
   badge(readState(read))),
  keyvalues([
   ['API',read.api],
   ['调用结果',read.outcome],
   ['返回数量',read.value_count??read.count],
   ['值预览',read.value_preview],
   ['应用栈',read.app_frame||null],
   ['时间',read.ts!==null&&read.ts!==undefined?date(read.ts):null]
  ]),
  h('details',{},h('summary',{},'原始读取证据'),json(read)));
}

const ACTION_LABELS={
 consent:'同意隐私弹窗',
 permission:'允许系统权限',
 checkbox:'勾选协议',
 dismiss:'关闭开屏/弹窗',
 explore:'主动交互点击',
 swipe:'滑动浏览',
 back:'返回上一页',
 monkey:'随机交互触发',
};

function triggeredAfter(ts,reads,flows){
 if(ts===null||ts===undefined)return {reads:[],domains:[]};
 const rHits=reads.filter(r=>r.ts!=null&&r.ts>=ts&&r.ts<=ts+5000);
 const rTypes=[...new Set(rHits.map(r=>r.data_type||r.api).filter(Boolean))];
 const fHits=flows.filter(f=>f.ts!=null&&f.ts>=ts&&f.ts<=ts+5000);
 const domains=[...new Set(fHits.map(f=>f.host).filter(Boolean))];
 return {reads:rTypes.slice(0,4),domains:domains.slice(0,4)};
}

function consentCard(event,taskId,reads,flows,artSet){
 const tag=ACTION_LABELS[event.action]||(event.signal==='POLICY_VIEW'?'浏览隐私政策':event.signal==='PERM_REQUEST'?'申请系统权限':event.signal||'交互事件');
 const isLlm=event.decision_source==='llm';
 const srcTag=isLlm?'LLM 辅助决策':event.decision_source==='stagnation'?'停滞回退':'启发式规则';
 const hasShot=Boolean(event.screenshot&&(!artSet||artSet.has(event.screenshot)));
 const shotUrl=hasShot?`/api/tasks/${taskId}/artifact/${encodeURIComponent(event.screenshot)}`:null;
 const trig=triggeredAfter(event.ts,reads,flows);

 const thumb=shotUrl?h('button',{
  class:'story-thumb',type:'button',title:'点击放大查看标注红框截图',
  onclick:()=>openLightbox(shotUrl,`${event.evidence_id||''} · ${event.label||tag}`)
 },h('img',{src:shotUrl,alt:event.label||tag,loading:'lazy'})):null;

 const metaRow=h('div',{class:'row-actions'},
  badge(isLlm?'done':'neutral',srcTag),
  event.filtered_danger_count>0?badge('amber',`护栏拦截 ${event.filtered_danger_count} 处高危`):null,
  badge(event.action==='consent'||event.action==='permission'?'done':'neutral',tag));

 const reasonEl=event.reason?h('div',{class:'story-reason'},h('span',{class:'story-reason-tag'},'AI 决策理由'),event.reason):null;

 const causalChips=[];
 for(const rt of trig.reads)causalChips.push(h('span',{class:'story-chip read'},`点击后 5s 读取 · ${rt}`));
 for(const dm of trig.domains)causalChips.push(h('span',{class:'story-chip flow mono'},`点击后 5s 外连 · ${dm}`));
 const causalEl=causalChips.length?h('div',{class:'story-causal'},causalChips):null;

 const mainCol=h('div',{class:'story-main'},
  h('div',{class:'evidence-title'},h('strong',{},`${event.evidence_id||'—'} · ${event.label||tag}`),metaRow),
  reasonEl,
  causalEl,
  keyvalues([
   ['动作类型',event.action||event.signal],
   ['目标控件 / 权限',event.label||event.permission||event.permissions],
   ['控件坐标',Array.isArray(event.bounds)?`[${event.bounds.join(', ')}]`:Array.isArray(event.point)?`(${event.point.join(', ')})`:null],
   ['时间',event.ts!==null&&event.ts!==undefined?date(event.ts):null]
  ]),
  h('details',{},h('summary',{},'原始时序证据'),json(event)));

 return h('div',{class:`evidence-item ${thumb?'story-card':''}`},thumb,mainCol);
}

const FILE_LABELS={
 'capture.pcap':'原始流量包 (capture.pcap)',
 'flows.jsonl':'网络流明细 (flows.jsonl)',
 'privacy.jsonl':'敏感读取 (privacy.jsonl)',
 'consent.jsonl':'交互时序 (consent.jsonl)',
 'exploration.jsonl':'UI 探索轨迹 (exploration.jsonl)',
 'sslkeylog.log':'TLS 密钥日志 (sslkeylog.log)',
 'appops.txt':'系统 AppOps (appops.txt)',
};

function flowCard(flow){
 const plaintext=flow.scheme==='http';
 const isTshark=flow.attribution==='tshark + TLS Keylog';
 const tags=safeList(flow.request_tags||flow.sensitive_tags);
 const badgeText=plaintext
  ?'HTTP 明文'
  :isTshark
   ?`TLS 实解${flow.http_version?` (HTTP/${flow.http_version})`:''}`
   :flow.intercepted_tls
    ?'应用内明文 (Frida)'
    :(flow.scheme?.toUpperCase()||'传输层');
 return h('div',{class:'evidence-item'},
  h('div',{class:'evidence-title'},
   h('strong',{class:'mono'},`${flow.evidence_id||'—'} · ${flow.method||'—'} ${flow.host||'未知主机'}`),
   badge(plaintext?'high':flow.intercepted_tls?'done':'neutral',badgeText)),
  keyvalues([
   ['目标端口',flow.dst_port],
   ['数据包 / 字节',flow.packets!=null?`${flow.packets} 包 / ${flow.bytes??0} B`:null],
   ['请求路径',flow.path||'无'],
   ['响应码',flow.status_code??'无'],
   ['请求体摘要',flow.body_preview||'无'],
   ['敏感 / 分类标签',tags.length?tags.join('、'):'无敏感参数命中'],
   ['归因',flow.attribution],
   ['传输协议',flow.scheme],
   ['时间',flow.ts!==null&&flow.ts!==undefined?date(flow.ts):null]
  ]),
  h('details',{},h('summary',{},'原始流量证据'),json(flow)));
}

function frameEvidence(frames){
 const shots=frames.map(frame=>{
  const title=frame.kind==='storyboard'?`步骤 ${frame.step.slice(5,-4)}`:
   `录像 ${(frame.time_ms/1000).toFixed(1)} 秒`;
  return h('button',{class:'shot-card',type:'button',onclick:()=>openLightbox(frame.url,title)},
   h('img',{src:frame.url,alt:title,loading:'lazy'}),h('span',{},title));
 });
 return h('div',{class:'section-gap'},panel('UI 截图证据',null,h('div',{class:'panel-body shot-grid'},shots)));
}

export async function renderEvidence(){
 const task=selectedTask();
 const root=h('div',{},header('DYNAMIC EVIDENCE','动态证据','展示模拟器自动运行期间捕获的敏感 API 读取、AI 主动交互故事板、网络流量与现场截图。'));
 if(!task){root.append(panel('会话证据',null,empty('还没有动态证据','上传 APK 后将自动在模拟器中运行并采集动态证据。','pulse')));return root;}
 const data=await get(`/api/tasks/${task.id}/evidence`);
 const frames=safeList(data.ui_frames);
 if(frames.length)root.append(frameEvidence(frames));
 if(!data.available){
  const dynState=task.stages?.dynamic?.state;
  const msg=['queued','running'].includes(dynState)?'正在模拟器中自动执行动态采集与流量抓包，完成后将自动展示…':(task.stages?.dynamic?.reason||data.reason||'上传 APK 时会自动执行动态采集，请确认模拟器已在线。');
  root.append(panel('会话证据',null,empty(['queued','running'].includes(dynState)?'动态采集运行中':'暂无动态证据',msg,'pulse')));
  return root;
 }
 const bundle=data.bundle||{};
 const reads=safeList(bundle.dynamic?.reads),consent=safeList(bundle.dynamic?.consent_timeline),flows=safeList(bundle.traffic?.flows);
 const explore=bundle.dynamic?.exploration||{};
 const domainsCount=new Set(flows.map(f=>f.host).filter(Boolean)).size;
 root.append(h('div',{class:'summary-strip'},
  h('div',{class:'summary-item'},h('label',{},'敏感读取'),h('strong',{},reads.length),h('small',{},'Frida + AppOps')),
  h('div',{class:'summary-item'},h('label',{},'交互与权限事件'),h('strong',{},consent.length),h('small',{},explore.engine==='llm'?`LLM 辅助 (${explore.llm_steps??0} 步)`:'主动 UI 探索记录')),
  h('div',{class:'summary-item'},h('label',{},'捕获网络流'),h('strong',{},flows.length),h('small',{},`${domainsCount} 个外连域名`)),
  h('div',{class:'summary-item'},h('label',{},'运行缺口'),h('strong',{},evidenceGaps(data).length),h('small',{},bundle.app?.device||'本机'))));

 const arts=safeList(data.artifacts);
 if(arts.length){
  const overviewShots=arts.filter(n=>['launch.png','notice.png','explore.png'].includes(n));
  const files=arts.filter(n=>!n.endsWith('.png'));
  const shotNames={'launch.png':'启动首屏','notice.png':'隐私政策弹窗','explore.png':'主动探索界面'};
  const artBody=h('div',{class:'panel-body'});
  if(overviewShots.length){
   artBody.append(h('div',{class:'shot-grid'},overviewShots.map(n=>{
    const url=`/api/tasks/${task.id}/artifact/${encodeURIComponent(n)}`;
    const title=shotNames[n]||n;
    return h('button',{class:'shot-card',type:'button',onclick:()=>openLightbox(url,title)},h('img',{src:url,alt:title,loading:'lazy'}),h('span',{},title));
   })));
  }
  if(files.length){
   artBody.append(h('div',{class:'heading-actions'},files.map(n=>h('a',{class:'button secondary',href:`/api/tasks/${task.id}/artifact/${encodeURIComponent(n)}`,download:n},icon('link'),`下载 ${FILE_LABELS[n]||n}`))));
  }
  root.append(h('div',{class:'section-gap'},panel('采集现场证据','点击截图放大预览，支持下载原始 PCAP、轨迹与系统日志',artBody)));
 }
 const content=h('div',{class:'tab-content'});let selected=flows.length&&!reads.length?'flows':'reads';
 const choices=[['reads',`敏感读取 (${reads.length})`],['consent',`交互时序 (${consent.length})`],['flows',`网络流量 (${flows.length})`],['health','采集状态']];
 const seg=segmentedControl(choices,id=>{selected=id;seg.sync(id);draw();},selected);
 function draw(){
  if(selected==='health'){
   const isLlm=explore.engine==='llm';
   const engineLabel=isLlm?'受约束 LLM 辅助（超时/异常自动降级启发式）':'启发式状态机';
   const rows=[
    ['采集方法',bundle.capture_method],
    ['设备',bundle.app?.device],
    ['UI 探索引擎',engineLabel],
    ['探索交互步数',explore.steps!=null?`${explore.steps} 步${isLlm?`（LLM ${explore.llm_steps??0} 步 / 启发式 ${explore.heuristic_steps??0} 步）`:''}`:`${consent.length} 条交互事件`],
   ];
   if(explore.total_danger_filtered!=null){
    rows.push(['安全护栏拦截高危控件',`${explore.total_danger_filtered} 次`]);
   }
   if(isLlm){
    rows.push(['LLM 自动降级次数',`${explore.degradation_count??0} 次${explore.degradation_reasons?.length?`（${explore.degradation_reasons[0]}）`:''}`]);
   }
   if(explore.activities?.length){
    rows.push(['覆盖 Activity',`${explore.activities.length} 个（${explore.activities.slice(0,4).join('、')}）`]);
   }
   content.replaceChildren(h('div',{class:'panel-body'},
    h('h3',{},'采集方式与 UI 探索运行记录'),
    keyvalues(rows),
    h('ul',{class:'gaps section-gap'},evidenceGaps(data).map(x=>h('li',{},formatGap(x))))));
   return;
  }
  if(selected==='flows'){
   const domains=[...new Set(flows.map(f=>f.host).filter(Boolean))];
   const head=domains.length?h('div',{class:'domain-chips'},domains.map(d=>h('span',{class:'domain-chip'},d))):null;
   content.replaceChildren(flows.length?h('div',{},head,flows.map(flowCard)):empty('本轮未捕获到网络流量','可确认模拟器网络连通状态。','link'));
   return;
  }
  if(selected==='consent'){
   const artSet=new Set(arts);
   const bar=explore.engine?h('div',{class:'story-bar'},
    h('span',{},`探索引擎：${explore.engine==='llm'?'受约束 LLM 辅助':'启发式状态机'}`),
    explore.llm_steps!=null?h('span',{},`LLM 有效决策 ${explore.llm_steps} 步`):null,
    explore.total_danger_filtered!=null?h('span',{},`安全护栏过滤高危控件 ${explore.total_danger_filtered} 次`):null):null;
   content.replaceChildren(consent.length?h('div',{},bar,consent.map(ev=>consentCard(ev,task.id,reads,flows,artSet))):empty('本轮未记录到交互事件','当前样本在自动探索窗口内未触发交互事件。','pulse'));
   return;
  }
  content.replaceChildren(reads.length?h('div',{},reads.map(readCard)):empty('本轮未记录到敏感读取','当前样本在自动探索窗口内未触发该类事件。','pulse'));
 }
 draw();root.append(h('div',{class:'section-gap'},panel('会话证据浏览',`${bundle.capture_method||'动态采集'} · ${bundle.app?.package||''} · ${bundle.app?.device||'本机'}`,h('div',{},seg,content))));return root;
}
