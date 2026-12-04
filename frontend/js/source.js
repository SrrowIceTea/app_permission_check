import {get,post} from './api.js';
import {h,icon,button,empty,panel,safeList,toast} from './ui.js';

const KW = new Set((
 'abstract assert boolean break byte case catch char class const continue default do double else ' +
 'enum extends final finally float for goto if implements import instanceof int interface long native ' +
 'new package private protected public return short static strictfp super switch synchronized this ' +
 'throw throws transient try void volatile while var fun val object when in is null true false ' +
 'as typealias data sealed override open internal suspend lateinit companion init constructor by where out'
).split(' '));

function tokenizeJava(src) {
 const out = []; let i = 0, n = src.length, buf = '';
 const flush = () => { if (buf) { out.push([buf, '']); buf = ''; } };
 const push = (t, c) => { flush(); out.push([t, c]); };
 while (i < n) {
  const c = src[i], nx = src[i + 1];
  if (c === '/' && nx === '*') {
   let e = src.indexOf('*/', i + 2); e = e === -1 ? n : e + 2;
   push(src.slice(i, e), 'tok-com'); i = e; continue;
  }
  if (c === '/' && nx === '/') {
   let e = src.indexOf('\n', i); e = e === -1 ? n : e;
   push(src.slice(i, e), 'tok-com'); i = e; continue;
  }
  if (c === '"' || c === "'") {
   const tri = src.startsWith(c + c + c, i), q = tri ? c + c + c : c;
   let j = i + q.length;
   while (j < n) {
    if (src[j] === '\\') { j += 2; continue; }
    if (src.startsWith(q, j)) { j += q.length; break; }
    j++;
   }
   push(src.slice(i, j), 'tok-str'); i = j; continue;
  }
  if (c === '@' && /[A-Za-z_]/.test(nx || '')) {
   const m = /^@[A-Za-z_][\w.]*/.exec(src.slice(i));
   push(m[0], 'tok-ann'); i += m[0].length; continue;
  }
  if (/[0-9]/.test(c)) {
   const m = /^0[xX][0-9a-fA-F_]+|^\d[\d_]*(\.\d+)?([eE][+-]?\d+)?[fFdDlL]?/.exec(src.slice(i));
   if (m) { push(m[0], 'tok-num'); i += m[0].length; continue; }
  }
  if (/[A-Za-z_$]/.test(c)) {
   const m = /^[A-Za-z_$][\w$]*/.exec(src.slice(i))[0];
   if (KW.has(m)) push(m, 'tok-kw');
   else if (/^[A-Z][A-Za-z0-9_$]*$/.test(m)) push(m, 'tok-type');
   else buf += m;
   i += m.length; continue;
  }
  buf += c; i++;
 }
 flush();
 return out;
}

function renderHighlighted(text, highlightLine = 0) {
 const normalized = String(text || '').replace(/\r\n/g, '\n');
 const lines = normalized.split('\n');
 const gutter = h('div', {class: 'code-gutter', 'aria-hidden': 'true'},
  lines.map((_, idx) => {
   const n = idx + 1;
   return h('span', {class: n === highlightLine ? 'code-line-hit' : '', 'data-line': String(n)}, String(n));
  }));
 const code = h('code', {class: 'code-content'});
 const frag = document.createDocumentFragment();
 let lineNo = 1;
 let lineEl = h('div', {class: `code-line${lineNo === highlightLine ? ' code-line-hit' : ''}`, 'data-line': String(lineNo)});
 const nextLine = () => {
  frag.append(lineEl);
  lineNo++;
  lineEl = h('div', {class: `code-line${lineNo === highlightLine ? ' code-line-hit' : ''}`, 'data-line': String(lineNo)});
 };
 for (const [tok, cls] of tokenizeJava(normalized)) {
  const parts = tok.split('\n');
  for (let i = 0; i < parts.length; i++) {
   if (i > 0) nextLine();
   const part = parts[i];
   if (!part) continue;
   if (!cls) lineEl.append(document.createTextNode(part));
   else lineEl.append(h('span', {class: cls}, part));
  }
 }
 frag.append(lineEl);
 code.append(frag);
 return { el: h('div', {class: 'code-scroller', tabIndex: 0}, gutter, h('pre', {class: 'code-pre'}, code)), lineCount: lines.length };
}

function svgIcon(d, cls = 'tree-ico') {
 const s = document.createElementNS('http://www.w3.org/2000/svg', 'svg');
 for (const [k, v] of Object.entries({viewBox: '0 0 24 24', fill: 'none', stroke: 'currentColor', 'stroke-width': '1.8', 'stroke-linecap': 'round', 'stroke-linejoin': 'round', class: cls, 'aria-hidden': 'true'})) s.setAttribute(k, v);
 const p = document.createElementNS(s.namespaceURI, 'path'); p.setAttribute('d', d); s.append(p); return s;
}
const CHEVRON = () => svgIcon('M9 6l6 6-6 6', 'tree-chev');
const FOLDER = () => svgIcon('M3 7a2 2 0 0 1 2-2h4l2 2h8a2 2 0 0 1 2 2v8a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2z', 'tree-ico folder');
const FILE_ICO = () => svgIcon('M14 3H6a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V9z M14 3v6h6', 'tree-ico file');

function buildTree(files, pkgPrefix) {
 const root = {name: '', path: '', dirs: new Map(), files: [], count: 0};
 for (const f of files) {
  const parts = f.path.split('/');
  let cur = root; cur.count++;
  for (let i = 0; i < parts.length - 1; i++) {
   const seg = parts[i];
   if (!cur.dirs.has(seg)) cur.dirs.set(seg, {name: seg, path: parts.slice(0, i + 1).join('/'), dirs: new Map(), files: [], count: 0});
   cur = cur.dirs.get(seg); cur.count++;
  }
  cur.files.push({name: parts[parts.length - 1], path: f.path, size: f.size || 0});
 }
 // 压缩单子目录链（如 com/ruanmei/ithome），类似 IntelliJ / VS Code
 function compact(node) {
  for (const [k, child] of [...node.dirs.entries()]) {
   compact(child);
   if (child.files.length === 0 && child.dirs.size === 1) {
    const only = [...child.dirs.values()][0];
    only.name = child.name + '/' + only.name;
    node.dirs.delete(k);
    node.dirs.set(only.name, only);
   }
  }
 }
 compact(root);
 // 把应用自身包名目录排到最前
 const rank = p => (pkgPrefix && (p === pkgPrefix || p.startsWith(pkgPrefix + '/') || pkgPrefix.startsWith(p + '/')) ? 0 : 1);
 function sortNode(node) {
  const sortedDirs = [...node.dirs.values()].sort((a, b) => rank(a.path) - rank(b.path) || a.name.localeCompare(b.name));
  node.dirList = sortedDirs;
  node.files.sort((a, b) => a.name.localeCompare(b.name));
  sortedDirs.forEach(sortNode);
 }
 sortNode(root);
 return root;
}

function fmtSize(n) { return n >= 1024 ? `${(n / 1024).toFixed(1)} KB` : `${n} B`; }

export function openSourceModal(task, matches, initialIndex = 0, options = {}) {
 const list = safeList(matches);
 if (!list.length) return;
 let idx = Math.max(0, Math.min(initialIndex, list.length - 1));
 let loadSeq = 0;
 let currentText = '';

 const titleEl = h('strong', {class: 'source-modal-name'}, options.findingTitle || '反编译源码定位');
 const ruleEl = options.ruleId ? h('span', {class: 'rule-chip'}, options.ruleId) : null;
 const countEl = list.length > 1 ? h('span', {class: 'source-modal-count'}, '') : null;
 const prevBtn = list.length > 1 ? button('上一处', () => show(idx - 1), 'ghost') : null;
 const nextBtn = list.length > 1 ? button('下一处', () => show(idx + 1), 'ghost') : null;
 const copyBtn = button('复制源码', async () => {
  if (!currentText) return;
  try { await navigator.clipboard.writeText(currentText); toast('源码已复制到剪贴板'); }
  catch { toast('复制失败，请手动选中复制', true); }
 }, 'ghost');
 const treeBtn = typeof options.onOpenInTree === 'function'
  ? button('在源码树打开', () => {
     const hit = list[idx];
     close();
     void options.onOpenInTree(hit.path, hit.line);
    }, 'ghost')
  : null;
 const closeBtn = button('关闭', () => close(), 'ghost');

 const subEl = h('div', {class: 'source-modal-sub'});
 const bodyEl = h('div', {class: 'source-modal-body'});

 const dialog = h('div', {
  class: 'source-modal',
  role: 'dialog',
  'aria-modal': 'true',
  'aria-label': options.findingTitle || '反编译源码查看',
 },
  h('div', {class: 'source-modal-head'},
   h('div', {class: 'source-modal-title'}, titleEl, ruleEl, countEl),
   h('div', {class: 'source-modal-actions'}, prevBtn, nextBtn, copyBtn, treeBtn, closeBtn)),
  subEl,
  bodyEl);

 const backdrop = h('div', {
  class: 'source-modal-backdrop',
  onclick: e => { if (e.target === backdrop) close(); }
 }, dialog);

 function onKey(e) {
  if (e.key === 'Escape') { close(); return; }
  if (list.length > 1 && !['INPUT', 'TEXTAREA', 'SELECT'].includes(document.activeElement?.tagName || '')) {
   if (e.key === 'ArrowLeft' && idx > 0) show(idx - 1);
   else if (e.key === 'ArrowRight' && idx < list.length - 1) show(idx + 1);
  }
 }
 function close() {
  loadSeq++;
  backdrop.remove();
  document.removeEventListener('keydown', onKey);
 }

 async function show(nextIdx) {
  idx = Math.max(0, Math.min(nextIdx, list.length - 1));
  const hit = list[idx];
  const seq = ++loadSeq;
  if (countEl) countEl.textContent = `${idx + 1} / ${list.length}`;
  if (prevBtn) prevBtn.disabled = idx === 0;
  if (nextBtn) nextBtn.disabled = idx === list.length - 1;
  currentText = '';
  const metaSpan = h('span', {class: 'code-meta'}, '读取中…');
  subEl.replaceChildren(
   ...(hit.in_app_pkg ? [h('span', {class: 'source-hit-tag'}, '主包')] : []),
   h('span', {class: 'source-modal-path mono', title: hit.path}, hit.path),
   h('span', {class: 'source-line-pill'}, `第 ${hit.line} 行`),
   ...(hit.token ? [h('span', {class: 'rule-chip'}, `命中：${hit.token}`)] : []),
   metaSpan);
  bodyEl.replaceChildren(h('div', {class: 'loading'}, '加载反编译源码…'));
  try {
   const val = await get(`/api/tasks/${task.id}/source?path=${encodeURIComponent(hit.path)}`);
   if (seq !== loadSeq) return;
   currentText = val.text || '';
   const rendered = renderHighlighted(currentText, hit.line);
   metaSpan.textContent = `${rendered.lineCount} 行 · ${fmtSize(val.size || 0)}${val.truncated ? ' · 已截断' : ''}`;
   bodyEl.replaceChildren(rendered.el);
   if (hit.line > 0) {
    const hitEl = rendered.el.querySelector(`.code-line[data-line="${hit.line}"]`);
    if (hitEl) {
     requestAnimationFrame(() => {
      rendered.el.scrollTop = Math.max(0, hitEl.offsetTop - rendered.el.clientHeight / 2 + 20);
     });
    }
   }
  } catch (err) {
   if (seq !== loadSeq) return;
   metaSpan.textContent = '读取失败';
   bodyEl.replaceChildren(empty('读取源码失败', err.message, 'code'));
  }
 }

 document.addEventListener('keydown', onKey);
 document.body.append(backdrop);
 void show(idx);
}

export async function renderSource(task) {
 const container = h('div');
 const panelEl = panel('源码查看', null, container);
 panelEl.fileCount = 0;
 let st = task.stages?.decompile?.state || 'not_requested';
 let pollTimer = null;
 let openAtImpl = null;
 panelEl.openAt = async (path, line = 0) => {
  if (!openAtImpl) {
   toast('源码树尚未就绪，请先完成反编译', true);
   return;
  }
  await openAtImpl(path, line);
 };
 container.replaceChildren(h('div', {class: 'loading'}, '读取源码目录树…'));
 async function triggerDecompile() {
  try {
   await post(`/api/tasks/${task.id}/decompile`, {});
   toast('已启动 JADX 后台反编译，生成后将自动加载');
   st = 'running';
   await loadTree();
  } catch (err) {
   toast(`启动反编译失败：${err.message}`, true);
  }
 }
 async function loadTree() {
  if (pollTimer) { clearTimeout(pollTimer); pollTimer = null; }
  try {
   const data = await get(`/api/tasks/${task.id}/tree`);
   if (data.decompile_state) st = data.decompile_state;
   const allFiles = safeList(data.files);
   panelEl.fileCount = allFiles.length;
   if (!allFiles.length) {
    if (['queued', 'running'].includes(st)) {
     container.replaceChildren(empty(
      '正在后台自动反编译源码',
      'JADX 正在自动解析 Java 源码树，生成后将自动加载，也可手动刷新查看进度。',
      'code',
      button('刷新源码树', loadTree, 'ghost')
     ));
     pollTimer = setTimeout(() => { if (container.isConnected) void loadTree(); }, 4000);
    } else {
     container.replaceChildren(empty(
      '尚未反编译源码',
      task.stages?.decompile?.reason || data.reason || '当前任务尚未执行 JADX 反编译，点击下方按钮立即生成 Java 源码树。',
      'code',
      button('立即反编译源码', triggerDecompile, 'primary')
     ));
    }
    return;
   }
   const pkgPrefix = (task.apk?.package || '').replace(/\./g, '/');
   const expanded = new Set();
   let selectedPath = '', currentText = '', filter = '', openSeq = 0;

   const treePane = h('div', {class: 'tree-pane', role: 'tree'});
   const codeHead = h('div', {class: 'code-head'}, h('span', {class: 'code-path muted'}, '从左侧资源目录选择文件查看源码'));
   const codeBody = h('div', {class: 'code-body'}, empty('选择源码文件', '支持展开/折叠包目录与关键词过滤，点击任意 .java 文件查看高亮源码。', 'code'));
   const countLabel = h('small', {}, `${allFiles.length} 个源码文件${['queued', 'running'].includes(st) ? '（后台补充反编译中…）' : ''}`);

  async function openFile(file, targetLine = 0) {
   const seq = ++openSeq;
   selectedPath = file.path;
   drawTree();
   codeHead.replaceChildren(h('span', {class: 'code-path mono'}, file.path), h('span', {class: 'code-meta'}, '读取中…'));
   try {
    const val = await get(`/api/tasks/${task.id}/source?path=${encodeURIComponent(file.path)}`);
    if (seq !== openSeq) return;
    currentText = val.text || '';
    const rendered = renderHighlighted(currentText, targetLine);
    const copyBtn = button('复制源码', async () => {
     try { await navigator.clipboard.writeText(currentText); toast('源码已复制到剪贴板'); }
     catch { toast('复制失败，请手动选中复制', true); }
    }, 'ghost');
    codeHead.replaceChildren(
     h('span', {class: 'code-path mono', title: file.path}, file.path),
     h('div', {class: 'code-actions'},
      h('span', {class: 'code-meta'}, `${rendered.lineCount} 行 · ${fmtSize(val.size || 0)}${val.truncated ? ' · 已截断' : ''}`),
      copyBtn));
    codeBody.replaceChildren(rendered.el);
    if (targetLine > 0) {
     const hitEl = rendered.el.querySelector(`.code-line[data-line="${targetLine}"]`);
     if (hitEl) {
      requestAnimationFrame(() => {
       rendered.el.scrollTop = Math.max(0, hitEl.offsetTop - rendered.el.clientHeight / 2 + 20);
      });
     }
    }
   } catch (err) {
    if (seq !== openSeq) return;
    codeBody.replaceChildren(empty('读取源码失败', err.message, 'code'));
   }
  }

  function renderBranch(node, depth, forceOpen, inAppPkg = false) {
   const frag = document.createDocumentFragment();
   for (const dir of node.dirList) {
    const isOpen = forceOpen || expanded.has(dir.path);
    const isAppPkg = Boolean(pkgPrefix && (dir.path === pkgPrefix || dir.path.startsWith(pkgPrefix + '/')));
    const showMainTag = isAppPkg && !inAppPkg;
    const btn = h('button', {
     class: `tree-row tree-dir ${isOpen ? 'open' : ''}`, type: 'button',
     style: `padding-left:${10 + depth * 14}px`, title: dir.path,
     onclick: () => { if (expanded.has(dir.path)) expanded.delete(dir.path); else expanded.add(dir.path); drawTree(); }
    }, CHEVRON(), FOLDER(), h('span', {class: 'tree-name'}, dir.name),
       showMainTag ? h('span', {class: 'tree-tag'}, '主包') : null,
       h('span', {class: 'tree-cnt'}, String(dir.count)));
    frag.append(btn);
    if (isOpen) frag.append(renderBranch(dir, depth + 1, forceOpen, inAppPkg || isAppPkg));
   }
   for (const file of node.files) {
    const active = file.path === selectedPath;
    frag.append(h('button', {
     class: `tree-row tree-file ${active ? 'active' : ''}`, type: 'button',
     style: `padding-left:${26 + depth * 14}px`, title: file.path,
     onclick: () => openFile(file)
    }, FILE_ICO(), h('span', {class: 'tree-name'}, file.name)));
   }
   return frag;
  }

  // 初始默认展开应用主包或第一个目录，并自动打开主包第一个源码文件
  const initialTree = buildTree(allFiles, pkgPrefix);
  if (initialTree.dirList[0]) {
   const top = initialTree.dirList[0];
   expanded.add(top.path);
   if (top.dirList[0] && pkgPrefix && pkgPrefix.startsWith(top.path + '/')) expanded.add(top.dirList[0].path);
  }

  function drawTree() {
   const q = filter.trim().toLowerCase();
   const subset = q ? allFiles.filter(f => f.path.toLowerCase().includes(q)).slice(0, 600) : allFiles;
   countLabel.textContent = q ? `匹配 ${subset.length} 个文件` : `共 ${allFiles.length} 个文件`;
   const tree = q ? buildTree(subset, pkgPrefix) : initialTree;
   treePane.replaceChildren(subset.length ? renderBranch(tree, 0, Boolean(q)) : empty('没有匹配的源码路径', '尝试更短的类名或包名关键词。', 'search'));
  }

  drawTree();
  // 自动打开主包（或列表首个）可读源码，打开页面即看到美化代码
  const firstFile = allFiles.find(f => pkgPrefix && f.path.startsWith(pkgPrefix + '/')) || allFiles[0];
  if (firstFile) {
   const segs = firstFile.path.split('/');
   for (let i = 1; i < segs.length; i++) expanded.add(segs.slice(0, i).join('/'));
   void openFile(firstFile);
  }

  const searchInput = h('input', {
   type: 'search', placeholder: '搜索类名、包名或文件路径…', 'aria-label': '过滤源码路径',
   oninput: e => { filter = e.target.value; drawTree(); }
  });
  const toolbar = h('div', {class: 'toolbar'},
   h('label', {class: 'search-input'}, icon('search'), searchInput),
   countLabel,
   button('全部折叠', () => { expanded.clear(); drawTree(); }, 'ghost'));

  openAtImpl = async (path, line = 0) => {
   const target = allFiles.find(f => f.path === path);
   if (!target) {
    toast(`未在源码树中找到 ${path}`, true);
    return;
   }
   if (filter) {
    filter = '';
    searchInput.value = '';
   }
   const segs = target.path.split('/');
   for (let i = 1; i < segs.length; i++) expanded.add(segs.slice(0, i).join('/'));
   panelEl.scrollIntoView({behavior: 'smooth', block: 'start'});
   await openFile(target, line);
  };

  container.replaceChildren(toolbar, h('div', {class: 'ide-layout'}, treePane, h('div', {class: 'ide-editor'}, codeHead, codeBody)));
  if (['queued', 'running'].includes(st)) {
   pollTimer = setTimeout(() => { if (container.isConnected) void loadTree(); }, 6000);
  }
  } catch (error) {
   container.replaceChildren(empty('源码树暂不可用', error.message, 'code'));
  }
 }
 await loadTree();
 return panelEl;
}
