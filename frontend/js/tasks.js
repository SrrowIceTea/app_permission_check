import {state,selectTask} from './state.js';
import {h,icon,button,badge,header,empty,panel,table,date,stateLabels} from './ui.js';
import {emulatorPreview} from './emulator-preview.js';
export function chooseApk(){document.querySelector('#apk-input').click();}
export function chooseBundle(){document.querySelector('#bundle-input').click();}
function capabilities(){
 const health=state.health;const caps=health?.capabilities;
 const dev=health?.device;const ai=health?.ai;
 const items=[
  ['scan','静态分析',caps?.static,`aapt2 / dexdump · MOB-${health?.rules?.version||'—'}`],
  ['code','源码反编译',caps?.decompile,'JADX / Java'],
  ['pulse','动态采集',caps?.dynamic,dev?.reason||'等待 Android 模拟器启动'],
  ['book','在线 AI 研判',caps?.ai,ai?.model||ai?.reason||'配置 VSCAN_LLM_* 环境变量']
 ];
 return h('section',{class:'panel overview-environment','aria-labelledby':'overview-environment-title'},
  h('h2',{id:'overview-environment-title'},'运行环境状态'),
  h('div',{class:'capabilities'},items.map(([name,title,cap,desc])=>{
   const state=!health?'unknown':cap?.available?'done':cap?.booting?'running':'blocked';
   const label={unknown:'未连接',done:'就绪',running:'启动中',blocked:'未就绪'}[state];
   return h('div',{class:'capability'},h('span',{class:'capability-icon'},icon(name)),
    h('div',{class:'capability-text'},
     h('div',{class:'capability-label'},h('span',{},title),badge(state,label)),
     h('small',{},cap?.missing?.length?`未选定 ${cap.missing.join(' / ')}`:desc)));
  })));
}
function jobCard(){
 const job=state.job;if(!job)return null;
 const pct=Number.isFinite(job.percent)?Math.max(0,Math.min(100,job.percent)):0;
 return panel(['queued','running'].includes(job.state)?'正在自动执行全链路检测':'最近任务状态','静态扫描 → 模拟器动态抓包 → AI 研判 → PDF 报告',h('div',{class:'progress-card'},h('div',{class:'progress-heading'},h('b',{},job.stage||'等待处理'),badge(job.state)),h('div',{class:'progress-track'},h('div',{class:'progress-bar',style:`width:${pct}%`})),h('div',{class:'progress-meta'},h('span',{},job.error||'后台自动运行中，完成后自动更新'),h('span',{},`${pct}%`))),['queued','running'].includes(job.state)?button('取消',()=>window.dispatchEvent(new Event('lab:cancel')),'danger'):null);
}
function stagePills(task){
 const list=[['static','静态'],['dynamic','动态'],['ai','AI']];
 return h('div',{class:'stage-pills'},list.map(([k,lbl])=>{
  const st=task.stages?.[k]?.state||'not_requested';
  return h('span',{class:'stage-pill',title:`${lbl}：${stateLabels[st]||st}`},h('i',{class:`stage-dot ${st}`}),lbl);
 }));
}
function shortDate(value){
 if(!value)return '—';
 const d=new Date(value);
 if(Number.isNaN(+d))return String(value);
 const pad=n=>String(n).padStart(2,'0');
 return `${pad(d.getMonth()+1)}/${pad(d.getDate())} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}
export function renderTasks(){
 const tasks=state.tasks;
 const completed=tasks.filter(t=>t.stages?.static?.state==='done').length;
 const dynDone=tasks.filter(t=>t.stages?.dynamic?.state==='done').length;
 const rows=tasks.map(task=>h('tr',{},
  h('td',{class:'task-name-cell'},
   h('button',{class:'row-link task-title',title:task.name||task.apk?.name||task.id,onclick:()=>selectTask(task.id,'risk')},task.name||task.apk?.name||task.id),
   h('div',{class:'task-sub-row'},
    h('span',{class:'subtext mono',title:task.apk?.package||task.id},task.apk?.package||task.id),
    task.risk?badge(task.risk.risk_band||'info',`${task.risk.total_score} · ${task.risk.risk_band_zh||task.risk.risk_band}`):null)),
  h('td',{},stagePills(task)),
  h('td',{},badge(task.state)),
  h('td',{class:'col-time'},h('small',{title:date(task.created_at)},shortDate(task.created_at))),
  h('td',{class:'col-actions'},h('div',{class:'row-actions'},
   button('查看',()=>selectTask(task.id,'risk'),'ghost'),
   button('删除',()=>window.dispatchEvent(new CustomEvent('lab:delete',{detail:task.id})),'ghost row-danger')))));
 const tbl=rows.length?table(['应用 / 风险量化','阶段','状态','时间',''],rows,x=>x):null;
 if(tbl)tbl.classList.add('task-table-wrap');
 const summary=h('div',{class:'summary-strip overview-summary'},
   h('div',{class:'summary-item'},h('label',{},'检测任务'),h('strong',{},tasks.length),h('small',{},'当前工作空间样本')),
   h('div',{class:'summary-item'},h('label',{},'静态完成'),h('strong',{},completed),h('small',{},'权限与 DEX 敏感 API')),
   h('div',{class:'summary-item'},h('label',{},'动态完成'),h('strong',{},dynDone),h('small',{},'主动交互与流量抓包')),
   h('div',{class:'summary-item'},h('label',{},'PDF 报告'),h('strong',{},state.reports.length),h('small',{},'可在线预览与下载')));
 const recent=panel('最近任务',tasks.length?`共 ${tasks.length} 个检测任务 · 拖入新 APK 自动开始`:'直接将 APK 拖入窗口任意位置即可开始',tbl||empty('工作空间已就绪','直接将 APK 拖入窗口任意位置，或点击右上角「上传 APK 检测」。','upload',button('选择 APK 文件',chooseApk,'primary','upload')));
 const body=h('div',{},
  capabilities(),
  header('AUDIT OVERVIEW','任务总览','直接将 APK 拖入窗口任意位置，或点击右上角按钮上传，自动完成全链路检测。',[
   button('上传 APK 检测',chooseApk,'primary','upload')]),
  h('div',{class:'tasks-layout overview-layout'},
   h('div',{class:'overview-main'},summary,jobCard(),recent),
   emulatorPreview()));
 if(state.error)body.append(h('div',{class:'notice error section-gap'},icon('link'),state.error));
 return body;
}
