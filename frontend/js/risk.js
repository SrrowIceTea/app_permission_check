import {get} from './api.js';
import {selectedTask} from './state.js';
import {h,badge,header,empty,panel,safeList,table} from './ui.js';

function buildRiskGauge(risk){
 const ns='http://www.w3.org/2000/svg';
 const svg=document.createElementNS(ns,'svg');
 svg.setAttribute('viewBox','0 0 220 124');
 svg.setAttribute('class','risk-gauge-svg');
 svg.setAttribute('aria-label',`五因子风险分 ${risk.total_score??0}`);
 const arcPath='M 24 106 A 86 86 0 0 1 196 106';
 const arcLen=Math.PI*86;
 const pct=Math.max(0,Math.min(100,Number(risk.gauge_pct)||0));
 const dashOffset=arcLen*(1-pct/100);
 const band=risk.risk_band||'info';
 const strokeVar=['critical','high'].includes(band)?'var(--red)':['medium','undetermined'].includes(band)?'var(--amber)':'var(--green)';

 const track=document.createElementNS(ns,'path');
 track.setAttribute('d',arcPath);
 track.setAttribute('class','risk-gauge-track');
 const prog=document.createElementNS(ns,'path');
 prog.setAttribute('d',arcPath);
 prog.setAttribute('class','risk-gauge-arc');
 prog.setAttribute('stroke',strokeVar);
 prog.setAttribute('stroke-dasharray',String(arcLen.toFixed(2)));
 prog.setAttribute('stroke-dashoffset',String(dashOffset.toFixed(2)));
 svg.append(track,prog);
 return svg;
}

const INPUT_NAMES={permissions:'静态权限',reads:'敏感读取',flows:'网络流量',consent:'交互时序',policy:'隐私政策'};

function renderRlWeightsPanel(rl){
 if(!rl||!Array.isArray(rl.factors)||!rl.factors.length) return null;
 const metrics=rl.metrics||{};
 const aBase=Number(rl.alpha_base??1.0).toFixed(2);
 const aCal=Number(rl.alpha_calibrated??1.0).toFixed(2);
 const aDelta=Number((Number(aCal)-Number(aBase)).toFixed(2));
 const metaBits=[
  badge(rl.enabled?'done':'neutral',rl.enabled?'RL 奖励引导已校准':'基准权重 1.00×'),
  h('span',{class:'rl-meta-item mono'},`衰减 α：${aBase} → ${aCal}`,aDelta?h('em',{class:'rl-delta'},` (${aDelta>0?'+':''}${aDelta.toFixed(2)})`):null),
 ];
 if(metrics.samples){
  metaBits.push(h('span',{class:'rl-meta-item mono'},`校准样本 ${metrics.samples}`));
 }
 if(metrics.f1_before!=null&&metrics.f1_after!=null){
  metaBits.push(h('span',{class:'rl-meta-item mono'},`F1：${Number(metrics.f1_before).toFixed(2)} → ${Number(metrics.f1_after).toFixed(2)}`));
 }
 const rows=rl.factors.map(f=>{
  const base=Number(f.base??1.0);
  const cal=Number(f.calibrated??1.0);
  const delta=Number((f.delta??(cal-base)).toFixed(2));
  const pct=Math.max(0,Math.min(100,((cal-0.75)/(1.35-0.75))*100));
  const basePct=((1.0-0.75)/(1.35-0.75))*100;
  const deltaCls=delta>0?'up':delta<0?'down':'flat';
  const deltaTxt=delta>0?`+${delta.toFixed(2)}`:delta<0?delta.toFixed(2):'0.00';
  return h('div',{class:'rl-weight-row'},
   h('div',{class:'rl-weight-label'},
    h('strong',{},f.label||f.key),
    h('span',{class:'mono muted-key'},f.key||'')),
   h('div',{class:'rl-weight-track'},
    h('div',{class:'rl-weight-base',style:`left:${basePct.toFixed(1)}%`}),
    h('div',{class:'rl-weight-fill',style:`width:${pct.toFixed(1)}%`})),
   h('div',{class:'rl-weight-val mono'},
    `${base.toFixed(2)} → `,h('strong',{},cal.toFixed(2)),
    h('span',{class:`rl-delta-pill ${deltaCls}`},deltaTxt)));
 });
 return h('div',{class:'section-gap'},
  panel(
   '强化学习 · 五因子权重校准',
   '保持五因子公式完全可解释，基于奖惩信号将各因子权重约束在 [0.75, 1.35] 区间动态校准',
   h('div',{class:'panel-body'},
    h('div',{class:'rl-meta-bar'},metaBits),
    h('div',{class:'rl-weight-list'},rows))));
}

export async function renderRisk(){
 const task=selectedTask();
 const root=h('div',{},header('RISK QUANTIFICATION','风险量化','综合静态候选、动态敏感读取、外发流量与隐私政策覆盖情况，通过五因子可解释模型计算风险分值，并与证据置信度独立呈现。'));
 if(!task){
  root.append(panel('风险量化评估',null,empty('还没有可评估样本','上传 APK 后将自动汇总动静态证据并计算五因子量化风险。','shield')));
  return root;
 }
 const data=await get(`/api/tasks/${task.id}/evidence`);
 const risk=data.risk_assessment||data.bundle?.risk_assessment||null;
 if(!risk){
  const st=task.stages?.static?.state;
  const msg=['queued','running'].includes(st)?'正在执行静态分析与动态采集，完成后自动生成五因子风险量化评估…':'当前样本尚未产生可用于量化的动静态证据。';
  root.append(panel('风险量化评估',null,empty(['queued','running'].includes(st)?'量化评估计算中':'暂无量化结果',msg,'shield')));
  return root;
 }

 const conf=risk.confidence||{};
 const confPct=Math.round((Number(conf.score)||0)*100);
 const compPct=Math.round((Number(conf.input_completeness)||0)*100);
 const covPct=Math.round((Number(conf.data_type_coverage)||0)*100);
 const missing=safeList(conf.missing_inputs).map(k=>INPUT_NAMES[k]||k);
 const dims=safeList(risk.by_dimension);
 const byType=safeList(risk.by_data_type);
 const topItems=safeList(risk.top_items);

 root.append(h('div',{class:'summary-strip'},
  h('div',{class:'summary-item'},h('label',{},'五因子量化分'),h('strong',{},risk.total_score??0),h('small',{},risk.risk_band_zh||risk.risk_band||'—')),
  h('div',{class:'summary-item'},h('label',{},'证据置信度'),h('strong',{},`${confPct}%`),h('small',{},conf.level_zh||conf.level||'—')),
  h('div',{class:'summary-item'},h('label',{},'输入完整度'),h('strong',{},`${compPct}%`),h('small',{},missing.length?`缺：${missing.join('、')}`:'核心输入齐备')),
  h('div',{class:'summary-item'},h('label',{},'参与评分证据'),h('strong',{},risk.findings_scored??0),h('small',{},`类别覆盖 ${covPct}% · α = ${Number(risk.alpha??1.0).toFixed(2)}`))));

 const formulaBox=h('div',{class:'risk-formula'},
  h('div',{},'单条分 = 敏感度 × 路径 × 证据 × 非必要性 × 实值加成'),
  h('div',{},'总分 = Σ [ 单条分 / (1 + α(k − 1)) ]'),
  h('div',{class:'risk-formula-sub'},'置信度 C = 0.5·I + 0.5·R',h('sup',{},'0.5'),'（与风险分独立）'));

 const leftCol=h('div',{class:'risk-gauge-col'},
  h('div',{class:'risk-gauge-wrap'},
   buildRiskGauge(risk),
   h('div',{class:'risk-gauge-center'},
    h('strong',{class:'risk-score-val'},risk.total_score??0),
    h('span',{class:'risk-score-sub'},'五因子量化分'))),
  h('div',{class:'risk-verdict-row'},
   badge(risk.risk_band||'info',risk.risk_band_zh||risk.risk_band),
   badge(conf.level==='high'?'done':conf.level==='medium'?'neutral':'amber',`证据置信度 ${confPct}% · ${conf.level_zh||conf.level||'—'}`)),
  h('p',{class:'risk-meaning'},risk.risk_band_meaning||''),
  formulaBox);

 const rightCol=h('div',{class:'risk-dims'},
  h('div',{class:'risk-dims-head'},
   h('span',{},`分维度衰减后贡献（α = ${Number(risk.alpha??1.0).toFixed(2)}）`),
   h('small',{},'同一底层事实重复命中按 1/(1+α(k-1)) 收敛')),
  dims.map(d=>h('div',{class:'risk-dim-row'},
   h('div',{class:'risk-dim-top'},
    h('span',{class:'risk-dim-name'},d.label||d.key,badge(d.conclusion_level||'neutral')),
    h('span',{class:'risk-dim-num mono'},`${d.contributed??0} 分 · ${d.count??0} 条 (${d.share_pct??0}%)`)),
   h('div',{class:'risk-bar-track'},
    h('div',{class:'risk-bar-fill',style:`width:${Math.min(100,Math.max(d.contributed>0?4:0,Number(d.share_pct)||0))}%`})))));

 root.append(panel(
  '五因子可解释隐私风险量化评估',
  '静态候选 + 动态敏感读取 + 外发流量 + 读后外发时序关联 · 置信度不与风险分相乘',
  h('div',{class:'panel-body'},h('div',{class:'risk-grid'},leftCol,rightCol))));

 const rlPanel=renderRlWeightsPanel(risk.rl_calibration);
 if(rlPanel) root.append(rlPanel);

 if(byType.length){
  const tRows=byType.map(row=>h('tr',{},
   h('td',{},h('strong',{},row.data_type_zh||row.data_type||'权限声明'),row.data_type?h('span',{class:'subtext mono'},row.data_type):null),
   h('td',{},badge(row.max_conclusion_level||'neutral')),
   h('td',{class:'mono'},`${row.finding_count??0} 条`),
   h('td',{class:'mono'},`${row.contributed??0} 分`)));
  root.append(h('div',{class:'section-gap'},
   panel('按敏感数据类别贡献分布','展示各类敏感信息经重复衰减后的实际风险贡献',table(['敏感数据类别','最高结论等级','命中次数','衰减后贡献分'],tRows,x=>x))));
 }

 if(topItems.length){
  const iRows=topItems.map(it=>{
   const drv=it.score_derivation||{};
   const fmt=v=>Number(Number(v??1).toFixed(2));
   const expr=`敏感 ${fmt(drv.data_weight)} × 路径 ${fmt(drv.path_weight)} × 证据 ${fmt(drv.evidence_weight)} × 必要 ${fmt(drv.necessity_weight)} × 实值 ${fmt(drv.value_bonus)} × 衰减 ${fmt(it.decay_factor)}`;
   return h('tr',{},
    h('td',{},h('strong',{},it.title||it.rule_id||'—'),it.data_type_zh?h('span',{class:'subtext'},it.data_type_zh):null),
    h('td',{},badge(it.conclusion_level||'neutral')),
    h('td',{class:'mono'},expr),
    h('td',{class:'mono'},String(it.contributed??0)));
  });
  root.append(h('div',{class:'section-gap'},
   panel(`高贡献证据推导明细（Top ${topItems.length}）`,'每一条得分均保留完整五因子乘数与重复衰减推导，可逐项审计复核',table(['证据项 / 数据类别','结论上限','五因子 × 衰减推导','贡献分'],iRows,x=>x))));
 }

 return root;
}
