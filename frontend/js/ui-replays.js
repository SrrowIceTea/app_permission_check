import {get, request} from './api.js';
import {selectTask} from './state.js';
import {h, header, panel, empty, button, badge, keyvalues, date, toast, openLightbox} from './ui.js';

let activeKey = '';
let mountedPlayer;
let renderedCatalog;
const runKey = run => `${run.task_id}/${run.id}`;

export function replayTime(ms) {
  const seconds = Math.max(0, Math.floor(ms / 1000));
  return `${String(Math.floor(seconds / 60)).padStart(2, '0')}:${String(seconds % 60).padStart(2, '0')}`;
}

function frameBlob(video) {
  const canvas = document.createElement('canvas');
  const scale = Math.min(1, 1440 / Math.max(video.videoWidth, video.videoHeight));
  canvas.width = Math.round(video.videoWidth * scale);
  canvas.height = Math.round(video.videoHeight * scale);
  canvas.getContext('2d').drawImage(video, 0, 0, canvas.width, canvas.height);
  return new Promise((resolve, reject) => canvas.toBlob(
    blob => blob ? resolve(blob) : reject(new Error('浏览器无法生成截图')), 'image/png'));
}

function stepSource(step) {
  if (step.recovery) return '前台恢复';
  if (step.decision_source === 'llm') return step.control ? 'AI 选择' : 'AI 决策';
  if (step.decision_source === 'stagnation') return '停滞回退';
  return step.decision_source === 'heuristic' ? '规则操作' : '历史记录';
}

function stepDetails(step) {
  if (!step) return null;
  const control = step.control;
  const ai = step.decision_source === 'llm';
  const target = control && (control.label || (control.id != null ? `节点 ${control.id}` : null));
  const fields = [
    ['场景', step.scene],
    ['前台界面', step.activity],
    [ai ? 'AI 选择的控件' : '目标控件', target],
    ['资源名', control?.rid],
    ['控件类型', control?.cls],
    ['控件范围', step.bounds?.length ? step.bounds.join(', ') : null],
    [ai ? 'AI 决策理由' : '操作原因', step.reason],
    ['回退说明', step.degradation_reason === step.reason ? null : step.degradation_reason],
    ['交互证据', step.evidence_id],
    ['发生时间', step.ts == null ? null : date(step.ts)],
  ].filter(([, value]) => value != null && value !== '');
  const near = step.observations;
  const effects = near ? [
    ...near.reads.map(item => ['读取', item]),
    ...near.domains.map(item => ['外连', item]),
  ] : [];
  return h('section', {class: 'replay-step-detail', 'aria-label': '所选步骤详情'},
    h('div', {class: 'replay-step-heading'}, h('h3', {}, step.title || step.label || step.action),
      badge(ai ? 'done' : 'neutral', stepSource(step))),
    fields.length ? keyvalues(fields) : null,
    near ? h('div', {class: 'replay-observations'},
      h('h4', {}, '动作后 5 秒观察'),
      effects.length ? h('ul', {}, effects.map(([kind, item]) =>
        h('li', {}, `${kind} · ${item.label}${item.evidence_id ? ` · ${item.evidence_id}` : ''}`)))
        : h('p', {}, '敏感读取 0 条，外连域名 0 个')) : null);
}

function player(run) {
  const steps = Array.isArray(run.steps) ? run.steps : [];
  const preferred = steps.findIndex(step => step.url && step.decision_source === 'llm' && step.control);
  let stepIndex = preferred >= 0 ? preferred : Math.max(0, steps.findIndex(step => step.url && !step.recovery));
  let useVideo = Boolean(run.video_url && !steps.some(step => step.url));
  let saving = false;
  let videoFailed = false;
  let imageFailed = false;
  const video = run.video_url ? h('video', {controls: true, preload: 'metadata', playsInline: true,
    src: run.video_url, 'aria-label': 'UI 探索录像'}) : null;
  const image = h('img', {alt: '', class: 'storyboard-image'});
  const imageButton = h('button', {type: 'button', class: 'replay-image-button', 'aria-label': '放大步骤截图',
    onclick: () => {
      const step = steps[stepIndex];
      if (step?.url) openLightbox(step.url, step.title);
    }}, image);
  const missing = h('p', {class: 'replay-shot-missing'}, '该步骤的截图未留存');
  const position = h('span', {class: 'mono replay-position'});
  const feedback = h('span', {class: 'replay-feedback', role: 'status'});
  const detail = h('div', {class: 'replay-selected'});
  const jumpToEvidence = button('查看证据', () => selectTask(run.task_id, 'evidence'), 'secondary', 'pulse');
  const toggleMode = video ? button('录像回放', () => {
    useVideo = !useVideo;
    if (!useVideo) video.pause();
    showStep();
  }, 'secondary') : null;
  const save = button('保存步骤证据', async () => {
    saving = true;
    sync();
    feedback.textContent = '正在保存…';
    try {
      const base = `/api/tasks/${encodeURIComponent(run.task_id)}/ui-replays/${encodeURIComponent(run.id)}/frames`;
      const headers = {'X-VScan-UI-Evidence': '1'};
      let query, body;
      if (useVideo) {
        video.pause();
        query = `time_ms=${Math.round(video.currentTime * 1000)}`;
        body = await frameBlob(video);
        headers['Content-Type'] = 'image/png';
      } else {
        query = `step=${encodeURIComponent(steps[stepIndex].file)}`;
        body = '';
      }
      await request(`${base}?${query}`, {method: 'POST', headers, body});
      feedback.textContent = '已保存到动态证据';
      toast('关键画面已保存');
    } catch (error) {
      feedback.textContent = error.message;
      toast(error.message, true);
    } finally {
      saving = false;
      sync();
    }
  }, 'primary', 'scan');
  save.disabled = true;

  const stepButtons = steps.map((step, i) => {
    const number = String(step.step ?? i + 1).padStart(2, '0');
    const title = step.title || step.label || step.action || '界面交互';
    const target = step.control?.label || (step.control?.id != null ? `节点 ${step.control.id}` : '');
    return h('button', {class: 'replay-step', type: 'button', onclick: () => {
      stepIndex = i;
      if (useVideo && Number.isFinite(video.duration) && Number.isFinite(step.time_ms)) {
        video.pause();
        video.currentTime = Math.min(video.duration, step.time_ms / 1000);
      }
      showStep();
    }},
    step.url ? h('img', {class: 'replay-step-thumb', src: step.url, alt: '', loading: 'lazy'}) : null,
    h('span', {class: 'replay-step-text'},
      h('span', {class: 'mono'}, `${number} · ${step.scene || stepSource(step)}`),
      h('strong', {}, title),
      step.control ? h('small', {}, target && target !== title ? `${stepSource(step)} · ${target}` : stepSource(step)) : null));
  });

  function sync() {
    if (useVideo) {
      position.textContent = `${replayTime(video.currentTime * 1000)} / ${replayTime((video.duration || 0) * 1000)}`;
      save.disabled = saving || videoFailed || video.seeking || video.readyState < 2 || !video.videoWidth;
    } else {
      const step = steps[stepIndex];
      position.textContent = steps.length ? `${stepIndex + 1} / ${steps.length}` : '';
      save.disabled = saving || imageFailed || !step?.url || !image.complete || !image.naturalWidth;
      imageButton.hidden = !step?.url || imageFailed;
      missing.hidden = !imageButton.hidden;
    }
  }

  function showStep() {
    const step = steps[stepIndex];
    const content = stepDetails(step);
    detail.replaceChildren(...(content ? [content] : []));
    stepButtons.forEach((node, i) => node.setAttribute('aria-pressed', String(i === stepIndex)));
    feedback.textContent = '';
    if (video) video.hidden = !useVideo;
    if (toggleMode) toggleMode.textContent = useVideo ? '步骤截图' : '录像回放';
    save.textContent = useVideo ? '截取为证据' : '保存步骤证据';
    if (useVideo) {
      imageButton.hidden = true;
      missing.hidden = true;
    } else if (step?.url && image.getAttribute('src') !== step.url) {
      imageFailed = false;
      image.src = step.url;
      image.alt = step.title;
    }
    sync();
  }

  if (video) {
    for (const event of ['loadeddata', 'durationchange', 'seeking', 'seeked', 'timeupdate']) {
      video.addEventListener(event, sync);
    }
    video.addEventListener('error', () => {
      videoFailed = true;
      if (useVideo) feedback.textContent = '此录像暂时无法播放';
      sync();
    });
  }
  image.addEventListener('load', () => { imageFailed = false; sync(); });
  image.addEventListener('error', () => { imageFailed = true; sync(); });
  showStep();
  const aiCount = steps.filter(step => step.decision_source === 'llm' && step.control).length;
  const recoveryCount = steps.filter(step => step.recovery).length;
  const overview = [date(run.started_at), `${steps.length} 个步骤`, `AI 控件选择 ${aiCount} 次`];
  if (recoveryCount) overview.push(`前台恢复 ${recoveryCount} 次`);
  return panel(run.task_name, overview.join(' · '),
    h('div', {class: 'replay-review panel-body'},
      h('div', {class: 'replay-media'},
        h('div', {class: 'replay-screen'}, video, imageButton, missing),
        h('div', {class: 'replay-actions'}, position, save, jumpToEvidence, toggleMode),
        feedback),
      stepButtons.length ? h('section', {class: 'replay-steps', 'aria-label': 'UI 交互步骤'},
        detail, h('h3', {}, '交互步骤'), h('div', {class: 'replay-step-list'}, stepButtons)) : null));
}

export async function renderUiReplays() {
  const {runs} = await get('/api/ui-replays');
  const signature = JSON.stringify(runs);
  if (renderedCatalog?.signature === signature) return renderedCatalog.root;
  const root = h('div', {}, header('', '历史 UI 回放', '查看关键步骤截图、触发场景和 AI 选择的控件。'));
  renderedCatalog = {signature, root};
  if (!runs.length) {
    mountedPlayer?.node.querySelector('video')?.pause();
    mountedPlayer = undefined;
    root.append(panel('运行记录', null,
      empty('暂无 UI 回放', '完成一次 UI 探索后，步骤截图会出现在这里。', 'video')));
    return root;
  }
  const output = h('div', {class: 'replay-output'});
  const runButtons = runs.map(run => h('button', {class: 'replay-run', type: 'button', onclick: () => open(run)},
    h('strong', {}, run.task_name), h('span', {}, date(run.started_at)),
    h('small', {}, run.video_url ? '步骤与录像' : '步骤截图')));

  function open(run) {
    const key = runKey(run);
    activeKey = key;
    runButtons.forEach((node, index) => node.setAttribute('aria-pressed', String(runKey(runs[index]) === key)));
    const version = JSON.stringify(run);
    if (mountedPlayer?.version !== version) {
      mountedPlayer?.node.querySelector('video')?.pause();
      mountedPlayer = {version, node: player(run)};
    }
    output.replaceChildren(mountedPlayer.node);
  }

  open(runs.find(run => runKey(run) === activeKey) || runs[0]);
  root.append(h('div', {class: 'replay-layout'},
    panel('运行记录', null, h('div', {class: 'replay-runs', 'aria-label': '历史运行'}, runButtons)), output));
  return root;
}

window.addEventListener('hashchange', () => {
  if (location.hash !== '#replays') mountedPlayer?.node.querySelector('video')?.pause();
});
