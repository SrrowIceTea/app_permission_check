import {get,post,upload,request} from './api.js';
import {state,update,selectedTask,navigate} from './state.js';
import {h,icon,badge,empty,toast} from './ui.js';
import {renderTasks} from './tasks.js';
import {renderRisk} from './risk.js';
import {renderStatic} from './static.js';
import {renderEvidence} from './evidence.js';
import {renderPolicy} from './policy-ai.js';
import {renderReports} from './reports.js';
import {renderUiReplays} from './ui-replays.js';
const views={tasks:['任务总览','grid',renderTasks],risk:['风险量化','shield',renderRisk],static:['静态发现','scan',renderStatic],evidence:['动态证据','pulse',renderEvidence],replays:['历史 UI 回放','video',renderUiReplays],policy:['政策与研判','book',renderPolicy],reports:['报告中心','report',renderReports]};
let renderSequence=0,pollTimer=null,bootTimer=null,lastViewKey='';
const STAGE_LABEL={done:'已完成',running:'运行中',queued:'排队中',partial:'部分完成',failed:'失败',blocked:'受阻',not_requested:'待执行',cancelled:'已取消'};
function syncTheme(){
 const dark=document.documentElement.dataset.theme!=='light';
 const btn=document.querySelector('#theme-toggle');
 if(btn){
  btn.classList.toggle('is-dark',dark);
  btn.setAttribute('aria-checked',String(dark));
  btn.title=dark?'切换为浅色模式':'切换为深色模式';
 }
}
function toggleTheme(){
 const next=document.documentElement.dataset.theme==='light'?'dark':'light';
 document.documentElement.dataset.theme=next;
 try{localStorage.setItem('pl-theme',next);}catch{}
 syncTheme();
}
let popoverOpen=false;
function chevronSvg(){
 const s=document.createElementNS('http://www.w3.org/2000/svg','svg');
 s.setAttribute('viewBox','0 0 24 24');s.setAttribute('fill','none');s.setAttribute('stroke','currentColor');
 s.setAttribute('stroke-width','2');s.setAttribute('stroke-linecap','round');s.setAttribute('stroke-linejoin','round');
 s.setAttribute('class','task-chevron');
 const p=document.createElementNS(s.namespaceURI,'path');p.setAttribute('d','M6 9l6 6 6-6');s.append(p);return s;
}
function trashSvg(){
 const s=document.createElementNS('http://www.w3.org/2000/svg','svg');
 s.setAttribute('viewBox','0 0 24 24');s.setAttribute('fill','none');s.setAttribute('stroke','currentColor');
 s.setAttribute('stroke-width','1.8');s.setAttribute('stroke-linecap','round');s.setAttribute('stroke-linejoin','round');
 const p=document.createElementNS(s.namespaceURI,'path');
 p.setAttribute('d','M3 6h18M8 6V4h8v2M19 6l-1 14H6L5 6M10 11v6M14 11v6');s.append(p);return s;
}
function closePopover(){
 if(!popoverOpen)return;
 popoverOpen=false;
 document.querySelector('#task-popover')?.remove();
 document.querySelector('#task-trigger')?.setAttribute('aria-expanded','false');
}
function identity(){
 if(popoverOpen)return;
 const node=document.querySelector('#identity');const task=selectedTask();
 if(!task){popoverOpen=false;node.replaceChildren();return;}
 const apk=task.apk||{};
 const switcher=h('div',{class:'task-switcher'});
 const trigger=h('button',{
  id:'task-trigger',class:'task-trigger',type:'button','aria-haspopup':'listbox','aria-expanded':String(popoverOpen),
  onclick:e=>{
   e.stopPropagation();
   if(popoverOpen){closePopover();return;}
   popoverOpen=true;trigger.setAttribute('aria-expanded','true');
   const pop=h('div',{id:'task-popover',class:'task-popover',role:'listbox'},
    h('div',{class:'task-popover-head'},h('span',{},`历史样本（${state.tasks.length}）`),h('span',{},'点击切换或删除')),
    ...state.tasks.map(t=>{
     const active=t.id===task.id;
     const running=['queued','running'].includes(t.state);
     const row=h('div',{class:`task-option ${active?'active':''}`},
      h('button',{class:'task-option-main',type:'button',role:'option','aria-selected':String(active),onclick:()=>{closePopover();if(!active)update({selected:t.id});}},
       h('i',{class:'task-option-dot'}),
       h('div',{class:'task-option-text'},
        h('strong',{},t.name||t.apk?.name||t.id),
        h('small',{class:'mono'},t.apk?.package||t.id))),
      h('button',{class:'task-option-del',type:'button',disabled:running,title:running?'任务运行中无法删除':'删除此样本任务','aria-label':`删除 ${t.name||t.id}`,
       onclick:async ev=>{ev.stopPropagation();closePopover();await deleteTask(t.id);}},trashSvg()));
     return row;
    }));
   switcher.append(pop);
  }
 },icon('file'),h('div',{class:'task-trigger-meta'},h('strong',{},task.name||apk.name||task.id),apk.package?h('span',{class:'mono'},apk.package):null),chevronSvg());
 switcher.append(trigger);
 const stages=h('div',{class:'stage-inline'},[['static','静态'],['decompile','反编译'],['dynamic','动态'],['ai','AI'],['report','报告']].map(([key,label])=>{
  const st=task.stages?.[key]?.state||'not_requested';
  return h('span',{class:'stage-item',title:`${label}：${STAGE_LABEL[st]||st}${task.stages?.[key]?.reason?`（${task.stages[key].reason}）`:''}`},h('i',{class:`stage-dot ${st}`}),label);
 }));
 node.replaceChildren(h('div',{class:'task-bar'},switcher,stages));
}
async function render(){
 const token=++renderSequence;
 const id=location.hash.slice(1);state.view=views[id]?id:'tasks';
 const viewKey=`${state.view}:${state.selected||''}`;
 const switched=viewKey!==lastViewKey;
 document.querySelector('#breadcrumb-title').textContent=views[state.view][0];
 const nav=document.querySelector('#navigation');nav.replaceChildren(...Object.entries(views).map(([key,[label,name]],index)=>h('button',{class:`nav-item ${key===state.view?'active':''}`,'aria-current':key===state.view?'page':null,onclick:()=>{navigate(key);closeMenu();}},icon(name),label,h('span',{class:'nav-number'},`0${index+1}`))));
 identity();const view=document.querySelector('#view');
 if(switched&&!['tasks','reports'].includes(state.view))view.replaceChildren(h('div',{class:'loading'},'加载数据中…'));
 try{
  const content=await views[state.view][2]();
  if(token===renderSequence){
   if(view.firstElementChild!==content)view.replaceChildren(content);
   if(switched){
    view.classList.remove('view-enter');void view.offsetWidth;view.classList.add('view-enter');
    lastViewKey=viewKey;
   }
  }
 }catch(error){if(token===renderSequence)view.replaceChildren(empty('数据暂不可用',error.message,'link'));}
 document.title=`${views[state.view][0]} · V-scaner`;
 const service=document.querySelector('#service-badge');service.textContent=state.health?'移动端服务在线':'本地服务未连接';service.className=`status-tag ${state.health?'online':'offline'}`;
}
async function refresh(){
 try{
  const [health,tasks,reports]=await Promise.all([get('/api/health'),get('/api/tasks'),get('/api/reports')]);
  if(health.platform!=='mobile')throw new Error('请启动 mobile/workbench/server.py，当前连接的不是移动端服务。');
  const all=Array.isArray(tasks.tasks)?tasks.tasks:[];const selected=all.some(t=>t.id===state.selected)?state.selected:all[0]?.id||null;
  update({health,tasks:all,reports:(reports.reports||[]).filter(r=>r.available),selected,error:null});
  if(health.capabilities?.dynamic?.booting){clearTimeout(bootTimer);bootTimer=setTimeout(refresh,3000);}
 }catch(error){update({health:null,error:`${error.message} 启动命令：.\.venv\Scripts\python.exe mobile/workbench/server.py --port 8770`});}
}
async function acceptApk(file){
 if(state.busy)return;if(!file.name.toLowerCase().endsWith('.apk')){toast('请选择 .apk 文件。',true);return;}
 if(!file.size){toast('APK 文件为空。',true);return;}
 update({busy:true,job:null});
 try{const result=await upload(file);state.selected=result.task_id;await refresh();toast(result.cached?'已建立任务，复用匹配的静态缓存。':'APK 已接收，后台分析已开始。');navigate('tasks');await poll(result.job_id||result.job?.id||result.job);}catch(error){toast(error.message,true);}finally{update({busy:false});}
}
async function importBundle(file){
 if(state.busy)return;if(file.size>16*1024*1024){toast('证据包超过 16 MB，请使用精简脱敏的 JSON。',true);return;}
 update({busy:true});
 try{const value=JSON.parse(await file.text());const result=await post('/api/evidence/import',value);state.selected=result.task_id;await refresh();toast('证据包已导入，计数按实际条目计算。');navigate('evidence');}catch(error){toast(error instanceof SyntaxError?'JSON 解析失败，请检查证据包格式。':error.message,true);}finally{update({busy:false});}
}
async function runAction({taskId,action,payload={},label='后台任务'}){
 if(state.busy)return;
 update({busy:true,job:null});
 try{
  const result=await post(`/api/tasks/${encodeURIComponent(taskId)}/${action}`,payload);
  state.selected=taskId;await refresh();
  toast(`${label}已启动，请等待完成…`);
  await poll(result.job_id);
 }catch(error){toast(error.message,true);}
 finally{update({busy:false});}
}
async function deleteTask(taskId){
 try{await request(`/api/tasks/${encodeURIComponent(taskId)}`,{method:'DELETE'});await refresh();toast('任务已删除。');}
 catch(error){toast(error.message,true);}
}
async function poll(id){
 clearTimeout(pollTimer);if(!id)return;
 try{const job=await get(`/api/jobs/${encodeURIComponent(id)}`);update({job});await refresh();
  if(['queued','running'].includes(job.state)){pollTimer=setTimeout(()=>poll(id),1500);}else{if(job.state==='failed')toast(job.error||'任务失败，原始产物已保留。',true);else if(job.state==='done')toast('任务处理完成，数据已更新。');}
 }catch(error){toast(`任务状态读取失败：${error.message}`,true);}
}
function syncMenu(){const sidebar=document.querySelector('#sidebar');const hidden=matchMedia('(max-width:760px)').matches&&!sidebar.classList.contains('open');sidebar.inert=hidden;sidebar.setAttribute('aria-hidden',String(hidden));}
function closeMenu(){document.querySelector('#sidebar').classList.remove('open');document.querySelector('#menu-toggle').setAttribute('aria-expanded','false');syncMenu();}
window.addEventListener('hashchange',render);window.addEventListener('lab:change',render);
window.addEventListener('lab:upload',e=>acceptApk(e.detail));window.addEventListener('lab:import',e=>importBundle(e.detail));
window.addEventListener('lab:action',e=>runAction(e.detail));window.addEventListener('lab:delete',e=>deleteTask(e.detail));
window.addEventListener('lab:cancel',async()=>{if(!state.job)return;try{await post(`/api/jobs/${state.job.id}/cancel`,{});toast('已请求取消，当前子进程结束后更新状态。');}catch(error){toast(error.message,true);}});
for(const [id,handler] of [['apk-input',acceptApk],['bundle-input',importBundle]])document.querySelector(`#${id}`).addEventListener('change',e=>{const file=e.target.files[0];e.target.value='';if(file)handler(file);});
document.querySelector('.skip-link').addEventListener('click',e=>{e.preventDefault();const workspace=document.querySelector('#workspace');workspace.focus();workspace.scrollIntoView({block:'start'});});
document.querySelector('#refresh').addEventListener('click',refresh);
document.querySelector('#theme-toggle')?.addEventListener('click',toggleTheme);
syncTheme();
document.querySelector('#menu-toggle').addEventListener('click',()=>{const open=document.querySelector('#sidebar').classList.toggle('open');document.querySelector('#menu-toggle').setAttribute('aria-expanded',String(open));syncMenu();});
document.addEventListener('click',e=>{if(!e.target.closest('#sidebar')&&!e.target.closest('#menu-toggle'))closeMenu();if(!e.target.closest('.task-switcher'))closePopover();});
let dragDepth=0;
const dropOverlay=document.querySelector('#drop-overlay');
function setDropVisible(show){
 if(!dropOverlay)return;
 dropOverlay.hidden=!show;
 dropOverlay.setAttribute('aria-hidden',String(!show));
}
function hasFiles(e){return Array.from(e.dataTransfer?.types||[]).includes('Files');}
window.addEventListener('dragenter',e=>{
 if(!hasFiles(e))return;
 e.preventDefault();
 dragDepth++;
 setDropVisible(true);
});
window.addEventListener('dragover',e=>{
 if(!hasFiles(e))return;
 e.preventDefault();
 if(e.dataTransfer)e.dataTransfer.dropEffect='copy';
});
window.addEventListener('dragleave',e=>{
 if(!hasFiles(e))return;
 dragDepth=Math.max(0,dragDepth-1);
 if(dragDepth===0)setDropVisible(false);
});
window.addEventListener('drop',e=>{
 if(!hasFiles(e))return;
 e.preventDefault();
 dragDepth=0;
 setDropVisible(false);
 const file=e.dataTransfer?.files?.[0];
 if(!file)return;
 const low=file.name.toLowerCase();
 if(low.endsWith('.apk'))acceptApk(file);
 else if(low.endsWith('.json'))importBundle(file);
 else toast(`暂不支持 ${file.name}，请拖入 .apk 安装包或 .json 证据包。`,true);
});
document.addEventListener('keydown',e=>{if(e.key==='Escape'){closeMenu();closePopover();dragDepth=0;setDropVisible(false);}});
matchMedia('(max-width:760px)').addEventListener('change',syncMenu);syncMenu();
await render();await refresh();
const active=state.tasks.find(t=>['queued','running'].includes(t.state)&&t.job_id);if(active)poll(active.job_id);
