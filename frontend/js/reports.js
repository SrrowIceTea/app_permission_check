import {state} from './state.js';
import {h,icon,header,empty,panel} from './ui.js';
export function renderReports(){
 const root=h('div',{},header('REPORT LIBRARY','报告中心','自动生成的中文 PDF 审计报告汇总，支持在线预览与下载。'));
 const reports=state.reports;
 if(!reports.length){
  root.append(panel('报告库',null,empty('还没有已生成的报告','上传 APK 完成全链路检测后，PDF 审计报告会自动生成并展示在这里。','report')));
  return root;
 }
 const list=h('div',{class:'report-list'}),preview=h('div');let selected=reports[0].id;
 function draw(){
  list.replaceChildren(...reports.map(r=>h('button',{class:`report-item ${r.id===selected?'active':''}`,onclick:()=>{selected=r.id;draw();}},icon('report'),h('div',{},h('strong',{},r.title),h('small',{},`任务 ${r.task_id||'—'}`)))));
  const r=reports.find(r=>r.id===selected)||reports[0];const url=`/api/reports/${encodeURIComponent(r.id)}/file`;
  const actions=h('div',{class:'heading-actions'},h('a',{class:'button secondary',href:url,target:'_blank',rel:'noopener'},icon('link'),'在新窗口打开 / 下载 PDF'));
  const viewer=h('iframe',{class:'report-preview',src:url,title:r.title});
  preview.replaceChildren(panel(r.title,null,viewer,actions));
 }
 draw();root.append(h('div',{class:'report-layout section-gap'},panel('已生成报告',`${reports.length} 份任务报告`,list),preview));return root;
}
