const paths = {
 grid:'M3 3h7v7H3z M14 3h7v7h-7z M3 14h7v7H3z M14 14h7v7h-7z',
 scan:'M4 8V4h4 M16 4h4v4 M20 16v4h-4 M8 20H4v-4 M7 12h10',
 pulse:'M3 12h4l3-7 4 14 3-7h4', book:'M3 4h7l2 2 2-2h7v15h-7l-2 2-2-2H3z M12 6v15',
 video:'M3 5h18v14H3z M10 9l5 3-5 3z',
 report:'M6 3h9l4 4v14H6z M14 3v5h5 M9 12h7 M9 16h7',
 upload:'M12 16V3 M7 8l5-5 5 5 M4 15v6h16v-6',
 arrow:'M5 12h14 M13 6l6 6-6 6', search:'M10 17a7 7 0 1 0 0-14 7 7 0 0 0 0 14 M15 15l6 6',
 shield:'M12 3l8 3v6c0 5-8 9-8 9s-8-4-8-9V6z M8 12l3 3 5-6',
 file:'M6 3h9l4 4v14H6z M14 3v5h5', check:'M5 12l4 4L19 6',
 clock:'M12 3a9 9 0 1 0 0 18 9 9 0 0 0 0-18 M12 7v5l3 2',
 code:'M8 6l-6 6 6 6 M16 6l6 6-6 6 M14 3l-4 18',
 close:'M6 6l12 12 M6 18L18 6', link:'M10 13l4-4 M8 16l-1 1a4 4 0 0 1-6-6l4-4a4 4 0 0 1 6 0 M16 8l1-1a4 4 0 0 1 6 6l-4 4a4 4 0 0 1-6 0',
};
export function h(tag, attrs={}, ...children) {
 const el=document.createElement(tag);
 for(const [key,val] of Object.entries(attrs)) {
  if(val===null || val===undefined || val===false) continue;
  if(key==='class') el.className=val;
  else if(key==='text') el.textContent=String(val);
  else if(key.startsWith('on')) el.addEventListener(key.slice(2).toLowerCase(),val);
  else if(key in el && !key.startsWith('aria-') && key!=='role') el[key]=val;
  else el.setAttribute(key,String(val));
 }
 for(const child of children.flat(Infinity)) if(child!==null && child!==undefined && child!==false) el.append(child instanceof Node?child:document.createTextNode(String(child)));
 return el;
}
export function icon(name,cls='') {
 const svg=document.createElementNS('http://www.w3.org/2000/svg','svg');
 for(const [k,v] of Object.entries({viewBox:'0 0 24 24',fill:'none',stroke:'currentColor','stroke-width':'1.6','stroke-linecap':'round','stroke-linejoin':'round','aria-hidden':'true',class:`icon ${cls}`})) svg.setAttribute(k,v);
 const path=document.createElementNS(svg.namespaceURI,'path');path.setAttribute('d',paths[name]||paths.file);svg.append(path);return svg;
}
export function button(label,action,style='secondary',name=null) {
 return h('button',{class:`button ${style}`,type:'button',onclick:action},name?icon(name):null,label);
}
export const stateLabels={done:'已完成',running:'运行中',queued:'排队中',failed:'失败',blocked:'不可用',partial:'部分可用',not_requested:'未执行',not_run:'未运行',not_probed:'未探测',cancelled:'已取消',denied:'被拒绝',error:'调用异常',call_only:'仅调用',unknown:'待核实',obtained:'已取得',empty:'空返回',ok:'正常',candidate:'候选',observed:'实测观测',correlated:'时序关联',possible:'可能',confirmed:'证据确认',high:'高',medium:'中',low:'低',info:'提示',critical:'严重',undetermined:'证据不足'};
export function badge(state,label=null) {return h('span',{class:`badge ${['done','ok','obtained','low'].includes(state)?'green':['failed','high','critical'].includes(state)?'red':['partial','candidate','running','medium','unknown','undetermined'].includes(state)?'amber':'neutral'}`},label||stateLabels[state]||state||'未知');}
export function header(kicker,title,description,actions=[]) {return h('div',{class:'page-heading'},h('div',{},kicker?h('div',{class:'eyebrow'},kicker):null,h('h1',{},title),description?h('p',{},description):null),h('div',{class:'heading-actions'},actions));}
export function empty(title,description,name='file',action=null) {return h('div',{class:'empty-state'},h('span',{class:'empty-icon'},icon(name)),h('h3',{},title),h('p',{},description),action);}
export function panel(title,subtitle,body,actions=null) {return h('section',{class:'panel'},h('div',{class:'panel-heading'},h('div',{},h('h2',{},title),subtitle?h('p',{},subtitle):null),actions),body);}
export function metric(label,value,note,name) {return h('div',{class:'metric'},h('div',{class:'metric-top'},h('span',{},label),icon(name)),h('div',{class:'metric-value'},value===null||value===undefined?'—':value),h('p',{},note));}
export function keyvalues(pairs) {return h('dl',{class:'keyvalues'},pairs.map(([k,v])=>[h('dt',{},k),h('dd',{},v===null||v===undefined||v===''?'未提供':v instanceof Node?v:typeof v==='object'?JSON.stringify(v):v)]));}
export function json(value) {return h('pre',{class:'json-block',tabIndex:0},JSON.stringify(value,null,2));}
export function date(value) {if(value===null||value===undefined||value==='')return '时间未提供';const d=new Date(value);return Number.isNaN(+d)?value:d.toLocaleString('zh-CN',{hour12:false});}
export function toast(message,error=false) {const node=h('div',{class:`toast ${error?'toast-error':''}`,role:error?'alert':'status'},icon(error?'close':'check'),message);document.querySelector('#toast-region').append(node);setTimeout(()=>node.remove(),6000);}
export function safeList(value) {return Array.isArray(value)?value:[];}
export function tabs(items,onChange,selected) {return h('div',{class:'tabs',role:'tablist'},items.map(([id,label])=>h('button',{class:id===selected?'tab active':'tab',role:'tab','aria-selected':id===selected,onclick:()=>onChange(id)},label)));}
export function segmentedControl(items,onChange,selected) {
 const thumb=h('span',{class:'seg-thumb','aria-hidden':'true'});
 const buttons=items.map(([id,label])=>h('button',{class:id===selected?'seg-btn active':'seg-btn',type:'button',role:'tab','aria-selected':id===selected,'data-id':id,onclick:()=>onChange(id)},label));
 const ctrl=h('div',{class:'seg-control',role:'tablist'},thumb,buttons);
 const wrap=h('div',{class:'seg-wrap'},ctrl);
 const sync=(activeId)=>{
  let target=buttons[0];
  for(const b of buttons){const on=b.dataset.id===activeId;b.classList.toggle('active',on);b.setAttribute('aria-selected',String(on));if(on)target=b;}
  if(target&&target.offsetWidth){thumb.style.width=`${target.offsetWidth}px`;thumb.style.transform=`translateX(${target.offsetLeft}px)`;}
 };
 requestAnimationFrame(()=>sync(selected));
 wrap.sync=sync;
 return wrap;
}
function inlineMd(text){
 const frag=document.createDocumentFragment();
 const re=/(`[^`]+`|\*\*[^*]+?\*\*|__[^_]+?__|\[[^\]]+\]\(https?:\/\/[^)\s]+\)|(?<!\*)\*[^*\s][^*]*?\*(?!\*))/g;
 let last=0,m;
 while((m=re.exec(text))){
  if(m.index>last)frag.append(document.createTextNode(text.slice(last,m.index)));
  const tok=m[0];
  if(tok.startsWith('`')) frag.append(h('code',{},tok.slice(1,-1)));
  else if(tok.startsWith('**')||tok.startsWith('__')) frag.append(h('strong',{},tok.slice(2,-2)));
  else if(tok.startsWith('[')){
   const lm=tok.match(/^\[([^\]]+)\]\((https?:\/\/[^)\s]+)\)$/);
   frag.append(lm?h('a',{href:lm[2],target:'_blank',rel:'noopener noreferrer'},lm[1]):document.createTextNode(tok));
  }else frag.append(h('em',{},tok.slice(1,-1)));
  last=m.index+tok.length;
 }
 if(last<text.length)frag.append(document.createTextNode(text.slice(last)));
 return frag;
}
function splitMdRow(line){
 let s=line.trim();
 if(s.startsWith('|')) s=s.slice(1);
 if(s.endsWith('|')&&!s.endsWith('\\|')) s=s.slice(0,-1);
 return s.split(/(?<!\\)\|/).map(c=>c.replace(/\\\|/g,'|').trim());
}
function isMdSep(line){
 if(!line.includes('|')) return false;
 const cells=splitMdRow(line);
 return cells.length>0&&cells.every(c=>/^:?-{2,}:?$/.test(c));
}
export function renderMarkdown(text){
 const box=h('div',{class:'md-prose',tabIndex:0});
 const lines=String(text||'').replace(/\r\n/g,'\n').split('\n');
 let list=null,listTag=null;
 const flush=()=>{if(list){box.append(list);list=null;listTag=null;}};
 for(let i=0;i<lines.length;i++){
  const raw=lines[i],line=raw.trim();
  if(!line){flush();continue;}
  if(line.startsWith('```')){
   flush();const code=[];i++;
   while(i<lines.length&&!lines[i].trim().startsWith('```')){code.push(lines[i]);i++;}
   box.append(h('pre',{class:'md-code'},h('code',{},code.join('\n'))));continue;
  }
  if(/^(?:---+|\*\*\*+|___+)$/.test(line)){flush();box.append(h('hr'));continue;}
  const hm=line.match(/^(#{1,4})\s+(.+)$/);
  if(hm){flush();const map={1:'h2',2:'h3',3:'h4',4:'h5'};box.append(h(map[hm[1].length]||'h4',{},inlineMd(hm[2])));continue;}
  if(line.includes('|')&&i+1<lines.length&&isMdSep(lines[i+1])){
   flush();
   const headers=splitMdRow(line);i+=2;
   const rows=[];
   while(i<lines.length){
    const r=lines[i].trim();
    if(!r||!r.includes('|')||isMdSep(r)) break;
    rows.push(splitMdRow(r));i++;
   }
   i--;
   box.append(h('div',{class:'table-scroll md-table-wrap'},
    h('table',{class:'md-table'},
     h('thead',{},h('tr',{},headers.map(c=>h('th',{scope:'col'},inlineMd(c))))),
     h('tbody',{},rows.map(r=>h('tr',{},headers.map((_,idx)=>h('td',{},inlineMd(r[idx]||'')))))))));
   continue;
  }
  if(line.startsWith('>')){
   flush();const qs=[];
   while(i<lines.length&&lines[i].trim().startsWith('>')){qs.push(lines[i].trim().replace(/^>\s?/,''));i++;}
   i--;
   box.append(h('blockquote',{class:'md-quote'},qs.map(q=>h('p',{},inlineMd(q)))));
   continue;
  }
  const indent=raw.length-raw.trimStart().length;
  const um=line.match(/^[-*•]\s+(.+)$/);
  if(um){if(!list||listTag!=='ul'){flush();list=h('ul');listTag='ul';}list.append(h('li',indent>=2?{class:'md-sub'}:{},inlineMd(um[1])));continue;}
  const om=line.match(/^\d+[.)]\s+(.+)$/);
  if(om){if(!list||listTag!=='ol'){flush();list=h('ol');listTag='ol';}list.append(h('li',indent>=2?{class:'md-sub'}:{},inlineMd(om[1])));continue;}
  flush();box.append(h('p',{},inlineMd(line)));
 }
 flush();
 return box;
}
export function openLightbox(src,title){
 const close=()=>{overlay.remove();document.removeEventListener('keydown',onKey);};
 const onKey=e=>{if(e.key==='Escape')close();};
 const overlay=h('div',{class:'lightbox',onclick:e=>{if(e.target===overlay)close();}},
  h('div',{class:'lightbox-box'},h('div',{class:'lightbox-head'},h('span',{},title),button('关闭',close,'ghost')),h('img',{src,alt:title})));
 document.addEventListener('keydown',onKey);
 document.body.append(overlay);
}
export function table(columns,rows,renderer) {return h('div',{class:'table-scroll'},h('table',{},h('thead',{},h('tr',{},columns.map(x=>h('th',{scope:'col'},x)))),h('tbody',{},rows.map(renderer))));}
