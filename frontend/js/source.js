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

function renderHighlighted(text) {
 const lines = String(text || '').replace(/\r\n/g, '\n').split('\n');
 const gutter = h('div', {class: 'code-gutter', 'aria-hidden': 'true'},
  lines.map((_, idx) => h('span', {}, String(idx + 1))));
 const code = h('code', {class: 'code-content'});
 const frag = document.createDocumentFragment();
 for (const [tok, cls] of tokenizeJava(lines.join('\n'))) {
  if (!cls) frag.append(document.createTextNode(tok));
  else frag.append(h('span', {class: cls}, tok));
 }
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

export async function renderSource(task) {
 const container = h('div');
 let st = task.stages?.decompile?.state || 'not_requested';
 let pollTimer = null;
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

  async function openFile(file) {
   const seq = ++openSeq;
   selectedPath = file.path;
   drawTree();
   codeHead.replaceChildren(h('span', {class: 'code-path mono'}, file.path), h('span', {class: 'code-meta'}, '读取中…'));
   try {
    const val = await get(`/api/tasks/${task.id}/source?path=${encodeURIComponent(file.path)}`);
    if (seq !== openSeq) return;
    currentText = val.text || '';
    const rendered = renderHighlighted(currentText);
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

  const toolbar = h('div', {class: 'toolbar'},
   h('label', {class: 'search-input'}, icon('search'), h('input', {
    type: 'search', placeholder: '搜索类名、包名或文件路径…', 'aria-label': '过滤源码路径',
    oninput: e => { filter = e.target.value; drawTree(); }
   })),
   countLabel,
   button('全部折叠', () => { expanded.clear(); drawTree(); }, 'ghost'));

  container.replaceChildren(toolbar, h('div', {class: 'ide-layout'}, treePane, h('div', {class: 'ide-editor'}, codeHead, codeBody)));
  if (['queued', 'running'].includes(st)) {
   pollTimer = setTimeout(() => { if (container.isConnected) void loadTree(); }, 6000);
  }
  } catch (error) {
   container.replaceChildren(empty('源码树暂不可用', error.message, 'code'));
  }
 }
 await loadTree();
 return panel('源码查看', '可折叠包目录树 · Java 语法高亮与行号视图', container);
}
