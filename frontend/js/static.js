import {get} from './api.js';
import {selectedTask} from './state.js';
import {h,icon,button,badge,header,empty,panel,keyvalues,json,safeList,table} from './ui.js';
import {chooseApk} from './tasks.js';
import {renderSource, openSourceModal} from './source.js';

const PREDICATE_TYPES = [
 '清单权限复核',
 '敏感 API 读取',
 '同意或授权前读取',
 '读取后外发',
 '超范围收集',
 '明文传输',
 '第三方共享',
 '政策披露不符',
];

function shortApis(apis) {
 return safeList(apis).map(a => {
  const cls = (a.class_name || '').split('.').pop();
  return cls ? `${cls}.${a.method_name}()` : `${a.method_name}()`;
 });
}

function targetMeta(f) {
 if (f.permission_short) return f.permission_short;
 const apis = shortApis(f.matched_apis);
 if (apis.length) return apis.slice(0, 2).join(' · ') + (apis.length > 2 ? ` 等 ${apis.length} 个` : '');
 return f.data_type_zh || '';
}

function formatBasis(refs) {
 const list = safeList(refs);
 if (!list.length) return '未提供';
 return list.map(r => `${r.title || r.doc || '依据'}${r.clause ? ` · ${r.clause}` : ''}`).join('；');
}

export async function renderStatic() {
 const task = selectedTask();
 const root = h('div', {}, header('STATIC ANALYSIS', '静态发现', null));
 if (!task) {
  root.append(panel('等待选择 APK', null, empty('还没有可分析的任务', '回到总览上传 APK，或选择一个已有任务。', 'scan', button('上传 APK', chooseApk, 'primary', 'upload'))));
  return root;
 }
 const data = await get(`/api/tasks/${task.id}/static`);
 if (!data.available) {
  root.append(panel('静态结果尚不可用', null, empty('没有静态产物', data.reason || task.stages?.static?.reason || '此任务尚未完成 APK 静态分析。', 'scan')));
  return root;
 }
 const findings = safeList(data.findings);
 const high = findings.filter(f => ['high', 'critical'].includes(f.severity)).length;
 const decState = task.stages?.decompile?.state || 'not_requested';
 const decLabel = {done: '已就绪', partial: '部分就绪', running: '反编译中', queued: '排队中', failed: '失败', blocked: '未就绪'}[decState] || '等待中';
 const sourcePanel = await renderSource(task);
 const fileCount = sourcePanel.fileCount || 0;
 const reasonText = task.stages?.decompile?.reason || '';
 const errMatch = reasonText.match(/(\d+)\s*个类反编译失败/);
 const errCount = Number(data.decompile?.errors || (errMatch ? errMatch[1] : 0));
 const decValue = fileCount > 0 ? `${fileCount.toLocaleString('zh-CN')} 文件` : decLabel;
 const decSub = fileCount > 0
  ? (['running', 'queued'].includes(decState)
   ? '后台补充反编译中'
   : (errCount > 0 ? `已就绪 · 跳过 ${errCount} 个混淆类` : '源码已就绪'))
  : '后台自动 JADX 反编译';
 root.append(h('div', {class: 'summary-strip'},
  h('div', {class: 'summary-item'}, h('label', {}, '规则命中'), h('strong', {}, findings.length), h('small', {}, '静态隐私风险线索')),
  h('div', {class: 'summary-item'}, h('label', {}, '高风险项'), h('strong', {}, high), h('small', {}, '高危 / 严重权限与 API')),
  h('div', {class: 'summary-item'}, h('label', {}, '规则覆盖'), h('strong', {}, data.rules_evaluated == null ? '—' : `${data.rules_evaluated} / ${data.rules_loaded ?? '—'}`), h('small', {}, 'MOB 移动端规则库')),
  h('div', {class: 'summary-item'}, h('label', {}, '源码反编译'), h('strong', {}, decValue), h('small', {}, decSub))));

 const list = h('div', {class: 'finding-list'});
 const detail = h('section', {class: 'panel detail'}, empty('选择一条发现', '点击左侧违规项查看详细规则与反编译源码位置。', 'scan'));
 let query = '', severity = 'all', ruleTypeZh = 'all', selection = -1, locSeq = 0;

 async function loadSources(f, box) {
  const seq = ++locSeq;
  box.replaceChildren(h('div', {class: 'source-hits-status'}, '正在检索反编译源码位置…'));
  try {
   const fid = f.finding_id || f.rule_id || '';
   const res = await get(`/api/tasks/${task.id}/finding-sources?finding_id=${encodeURIComponent(fid)}`);
   if (seq !== locSeq) return;
   if (!res.available) {
    box.replaceChildren(h('div', {class: 'source-hits-status'}, res.reason || '当前任务尚未完成源码反编译，可在下方源码查看面板启动反编译。'));
    return;
   }
   const matches = safeList(res.matches);
   const tokens = safeList(res.tokens);
   if (!matches.length) {
    box.replaceChildren(h('div', {class: 'source-hits-status'},
     `在已扫描的 ${res.scanned_files ?? 0} 个反编译文件中未检出直接引用${tokens.length ? `（检索特征：${tokens.slice(0, 4).join('、')}）` : ''}。`));
    return;
   }
   box.replaceChildren(
    h('div', {class: 'source-hits-head'},
     badge('neutral', `命中 ${matches.length} 处源码`),
     tokens.length ? h('span', {class: 'source-hits-tokens'}, `特征：${tokens.slice(0, 4).join(' · ')}`) : null),
    h('div', {class: 'source-hits'}, matches.map((m, idx) =>
     h('button', {
      type: 'button',
      class: 'source-hit-item',
      onclick: () => openSourceModal(task, matches, idx, {
       findingTitle: f.display_title || f.rule_id,
       ruleId: f.rule_id,
       onOpenInTree: (p, l) => sourcePanel.openAt(p, l),
      })
     },
      h('div', {class: 'source-hit-row'},
       m.in_app_pkg ? h('span', {class: 'source-hit-tag'}, '主包') : null,
       h('span', {class: 'source-hit-path mono'}, `${m.path}:${m.line}`),
       h('span', {class: 'source-hit-jump'}, '查看源码 ↗')),
      m.snippet ? h('code', {class: 'source-hit-snippet'}, m.snippet) : null))));
  } catch (err) {
   if (seq !== locSeq) return;
   box.replaceChildren(h('div', {class: 'source-hits-status'}, `源码检索失败：${err.message}`));
  }
 }

 function choose(f, index) {
  selection = index;
  draw();
  const apis = shortApis(f.matched_apis);
  const pairs = [
   ['规则编号', h('span', {class: 'rule-chip'}, f.rule_id || '—')],
   ['违规类型', f.rule_type_zh || f.rule_type || '静态规则'],
  ];
  if (f.permission_name) pairs.push(['涉及权限', h('span', {class: 'mono'}, f.permission_name)]);
  if (f.data_type_zh) pairs.push(['数据类型', f.data_type_zh]);
  pairs.push(['命中说明', f.summary || f.description || f.display_title || '—']);
  if (apis.length) {
   pairs.push(['命中 API', h('div', {class: 'api-chips'}, apis.map(a => h('span', {class: 'api-chip'}, a)))]);
  }
  pairs.push(['法规依据', formatBasis(f.basis_refs)]);

  const sourceBox = h('div', {class: 'source-hits-wrap'});
  detail.replaceChildren(
   h('div', {class: 'detail-head'},
    h('h3', {}, f.display_title || f.rule_id || '规则发现'),
    h('div', {class: 'detail-badges'},
     badge(f.severity || 'medium'),
     badge('neutral', f.rule_type_zh || f.rule_type || '静态规则'),
     f.rule_id ? h('span', {class: 'rule-chip'}, f.rule_id) : null)),
   keyvalues(pairs),
   h('div', {class: 'detail-section'},
    h('h4', {class: 'detail-section-title'}, '反编译源码定位'),
    sourceBox),
   h('details', {}, h('summary', {}, '查看原始规则 JSON'), json(f)));
  void loadSources(f, sourceBox);
 }

 function draw() {
  const q = query.trim().toLowerCase();
  const filtered = findings.map((f, i) => ({f, i})).filter(({f}) => {
   if (severity !== 'all' && f.severity !== severity) return false;
   if (ruleTypeZh !== 'all' && (f.rule_type_zh || f.rule_type) !== ruleTypeZh) return false;
   if (!q) return true;
   const hay = [
    f.display_title, f.rule_id, f.rule_type_zh, f.permission_name,
    f.data_type_zh, f.summary, ...shortApis(f.matched_apis),
   ].filter(Boolean).join(' ').toLowerCase();
   return hay.includes(q);
  });
  list.replaceChildren(filtered.length
   ? table(['违规类型 / 命中项', '风险', '类型', ''], filtered, ({f, i}) => {
      const meta = targetMeta(f);
      return h('tr', {class: i === selection ? 'selected' : ''},
       h('td', {},
        h('button', {class: 'row-link finding-title', onclick: () => choose(f, i)}, f.display_title || f.rule_id || '未命名规则'),
        h('div', {class: 'finding-meta'},
         f.rule_id ? h('span', {class: 'rule-chip'}, f.rule_id) : null,
         meta ? h('span', {class: 'finding-target'}, meta) : null)),
       h('td', {}, badge(f.severity || 'unknown')),
       h('td', {}, badge('neutral', f.rule_type_zh || f.rule_type || '静态规则')),
       h('td', {}, button('详情', () => choose(f, i), 'ghost', 'arrow')));
     })
   : empty(query || severity !== 'all' || ruleTypeZh !== 'all' ? '没有匹配的发现' : '本次扫描无规则命中', '当前筛选条件下无匹配项。', 'scan'));
 }

 const toolbar = h('div', {class: 'toolbar'},
  h('label', {class: 'search-input'}, icon('search'), h('input', {
   type: 'search', placeholder: '搜索违规类型、权限、API 或规则编号', 'aria-label': '搜索静态发现',
   oninput: e => { query = e.target.value; draw(); }
  })),
  h('select', {class: 'filter', 'aria-label': '筛选违规类型', onchange: e => { ruleTypeZh = e.target.value; draw(); }},
   [['all', '全部类型'], ...PREDICATE_TYPES.map(t => [t, t])].map(([v, l]) => h('option', {value: v}, l))),
  h('select', {class: 'filter', 'aria-label': '筛选风险等级', onchange: e => { severity = e.target.value; draw(); }},
   [['all', '全部风险'], ['critical', '严重'], ['high', '高风险'], ['medium', '中风险'], ['low', '低风险']].map(([v, l]) => h('option', {value: v}, l))));

 draw();
 if (findings.length) choose(findings[0], 0);
 const listPanel = panel('规则发现', `${findings.length} 条命中`, h('div', {}, toolbar, list));
 root.append(h('div', {class: 'split-detail'}, listPanel, detail));
 root.append(h('div', {class: 'section-gap'}, sourcePanel));
 const gaps = safeList(data.gaps);
 if (gaps.length) {
  root.append(h('div', {class: 'section-gap'}, panel('扫描日志与缺口', null, h('div', {class: 'panel-body'}, h('ul', {class: 'gaps'}, gaps.map(g => h('li', {}, typeof g === 'object' ? (g.detail || g.message || JSON.stringify(g)) : g)))))));
 }
 return root;
}
