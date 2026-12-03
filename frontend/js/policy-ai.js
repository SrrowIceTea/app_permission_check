import {get} from './api.js';
import {selectedTask} from './state.js';
import {h,badge,header,empty,panel,keyvalues,safeList,renderMarkdown,table} from './ui.js';

const SOURCE_LABELS = {
 apk_asset: 'APK 内置隐私政策文件',
 apk_url: '包内提取的政策链接（自动抓取）',
 runtime_url: '运行期捕获的政策链接（自动抓取）',
 UIAutomator: '动态首启隐私弹窗（UIAutomator 实采）',
};
function safeHttpUrl(url){
 if(typeof url!=='string')return null;
 const trimmed=url.trim();
 return /^https?:\/\//i.test(trimmed)?trimmed:null;
}
function formatCheckNote(c){
 const checks=safeList(c.checks);
 if(checks.length){
  const parts=checks.map(ch=>{
   if(ch.check==='min_chars')return `正文共 ${Number(ch.actual||0).toLocaleString()} 字（要求 ≥ ${ch.expected} 字）`;
   if(ch.check==='min_cjk_ratio')return `中文占比 ${(Number(ch.actual||0)*100).toFixed(1)}%（要求 ≥ ${(Number(ch.expected||0)*100).toFixed(0)}%）`;
   if(ch.check==='regex')return ch.met&&ch.match?`命中「${String(ch.match).slice(0,40)}」`:'未匹配常规特征，建议结合原文复核';
   return '';
  }).filter(Boolean);
  if(parts.length)return `${c.result==='proxy_met'?'已通过':'未命中'}：${parts.join('；')}`;
 }
 const req=String(c.requirement||'').replace(/\*\*/g,'').trim();
 if(c.result==='deferred')return req?`${req}（由 AI 结合原文研判）`:'由 AI 结合原文语义研判';
 if(c.result==='manual_required')return req?`${req}（结合界面截图复核）`:'涉及前端交互入口，结合界面截图复核';
 return String(c.note||req||'').replace(/\*\*/g,'');
}
const LINT_BADGE = {
 proxy_met: ['done', '规则命中'],
 proxy_not_met: ['high', '未命中'],
 deferred: ['neutral', '交由 AI 研判'],
 manual_required: ['neutral', '需人工核验'],
 not_evaluable: ['neutral', '未配置'],
};

export async function renderPolicy(){
 const task=selectedTask();
 const root=h('div',{},header('POLICY & ASSESSMENT','政策与研判','综合 APK 内置/官方链接/首启弹窗隐私政策、静态规则与动态实测行为，自动完成合规研判。'));
 if(!task){root.append(panel('政策与 AI 研判',null,empty('还没有检测任务','上传 APK 后将自动提取隐私政策并生成在线 AI 合规研判。','book')));return root;}
 const data=await get(`/api/tasks/${task.id}/evidence`);const policy=data.bundle?.policy;const ai=data.ai||{state:'not_run'};const review=data.ai_review;
  const safeUrl=safeHttpUrl(policy?.url);
  const policyBody=policy?.available&&policy.text?h('div',{},
  h('div',{class:'panel-body'},keyvalues([
   ['标题',policy.title],
   ['获取来源',SOURCE_LABELS[policy.source_kind]||policy.source_kind],
   safeUrl?['政策链接',h('a',{href:safeUrl,target:'_blank',rel:'noopener noreferrer'},safeUrl)]:(policy.url?['政策链接',String(policy.url)]:null),
   ['正文长度',`${policy.chars||policy.text.length} 字`],
  ].filter(Boolean))),
  h('div',{class:'policy-text',tabIndex:0},policy.text)
 ):empty(
  '未提取到隐私政策',
  '已依次检查 APK 内置资源、内嵌政策 URL 及首启弹窗，均未发现可读隐私政策文本（该应用可能未在包内提供隐私政策）。',
  'book'
 );
 const assessment=h('div',{class:'ai-stages'});
 const aiStage=task.stages?.ai?.state;
 if(review&&review.text){
  assessment.append(h('div',{class:'panel-body'},keyvalues([['模型',review.model],['生成时间',review.generated_at],['耗时',review.elapsed_ms?`${review.elapsed_ms} ms`:null]])),renderMarkdown(review.text));
 }else if(ai&&ai.state&&ai.state!=='not_run'&&ai.reason){
  assessment.append(empty('导入 AI 校验状态',`${ai.state}：${ai.reason}`,'book'));
 }else{
  const running=['queued','running'].includes(aiStage);
  assessment.append(empty(running?'AI 研判生成中':'暂无 AI 研判结果',running?'正在调用在线大模型综合分析隐私政策与动静态证据，请稍候…':(task.stages?.ai?.reason||'上传 APK 完成采集后会自动生成在线合规研判。'),'book'));
 }
 const labels={not_run:'未运行',queued:'排队中',running:'运行中',done:'已完成',failed:'失败'};
 const aiState=review?.text?'done':(aiStage||ai.state);
 root.append(h('div',{class:'grid-equal'},
  panel(policy?.title||'隐私政策 / 首启提示',SOURCE_LABELS[policy?.source_kind]||'APK 内置 / 官方链接 / 首启弹窗自动提取',policyBody),
  panel('在线 AI 合规研判',review?.model||labels[aiState]||aiState,assessment,badge(aiState==='done'?'done':aiState==='failed'?'failed':runningState(aiState),labels[aiState]||aiState))));

 const checks=safeList(policy?.lint?.checks);
 if(checks.length){
  const disclosed=Object.entries(policy?.disclosure||{}).filter(([,v])=>v&&v.found).map(([k])=>k);
  const lintWrap=h('div',{},
   disclosed.length?h('div',{class:'panel-body'},h('div',{class:'domain-chips'},h('span',{class:'subtext'},'政策提及数据类型：'),disclosed.map(k=>h('span',{class:'domain-chip'},k)))):null,
   table(['条款','合规检查项','判定状态','说明'],checks,c=>{
    const [tone,lbl]=LINT_BADGE[c.result]||['neutral',c.result];
    return h('tr',{},h('td',{class:'mono',style:'white-space:nowrap'},c.req_id),h('td',{},c.title),h('td',{},badge(tone,lbl)),h('td',{},formatCheckNote(c)));
   })
  );
  root.append(h('div',{class:'section-gap'},panel('政策合规条款检查',`共 ${checks.length} 条必备告知条款（基于 MOB 规则库）`,lintWrap)));
 }
 const gaps=safeList(data.gaps);
 if(gaps.length)root.append(h('div',{class:'section-gap'},panel('运行记录与缺口',null,h('div',{class:'panel-body'},h('ul',{class:'gaps'},gaps.map(g=>h('li',{},typeof g==='object'?g.detail||JSON.stringify(g):g)))))));
 return root;
}
function runningState(st){return ['queued','running'].includes(st)?'running':'not_run';}
