import {h, panel} from './ui.js';

const image = h('img', {alt: '本地 Android 模拟器画面', hidden: true});
const message = h('p', {class: 'preview-message'}, '正在等待模拟器画面…');
const serial = h('span', {class: 'preview-serial mono'});
const status = h('span', {class: 'preview-status', role: 'status'});
const surface = h('div', {class: 'emulator-screen', 'aria-live': 'off'}, image, message);
const preview = panel('模拟器画面', null, h('div', {class: 'preview-content'}, surface, serial), status);
preview.classList.add('emulator-preview');
preview.hidden = true;

image.addEventListener('load', () => {
  if (!image.naturalHeight) return;
  const ratio = String(image.naturalWidth / image.naturalHeight);
  if (surface.style.getPropertyValue('--preview-ratio') !== ratio) {
    surface.style.setProperty('--preview-ratio', ratio);
  }
});

let imageUrl;
let timer;
let pending = false;

function clearFrame() {
  if (imageUrl) URL.revokeObjectURL(imageUrl);
  imageUrl = undefined;
  image.removeAttribute('src');
  image.hidden = true;
  message.hidden = false;
}

function describe(state, device) {
  const labels = {
    live: '实时',
    booting: '开机中',
    unavailable: '重连中',
    offline: '',
  };
  preview.hidden = state === 'offline';
  if (preview.dataset.previewState === state && serial.textContent === (device || '')) return;
  preview.dataset.previewState = state;
  status.textContent = labels[state];
  serial.textContent = device || '';
  message.textContent = state === 'booting' ? '模拟器开机后自动显示画面' : '暂时无法读取画面，正在重试';
}

async function poll() {
  timer = undefined;
  if (!preview.isConnected || document.hidden) {
    clearFrame();
    return;
  }
  pending = true;
  let delay = 3200;
  try {
    const response = await fetch('/api/emulator/preview', {
      headers: {'X-VScan-Preview': '1'}, cache: 'no-store', signal: AbortSignal.timeout(9000),
    });
    if (!response.ok) throw new Error('预览暂不可用');
    if (response.headers.get('Content-Type')?.startsWith('image/jpeg')) {
      const blob = await response.blob();
      if (!preview.isConnected || document.hidden) return;
      const previous = imageUrl;
      imageUrl = URL.createObjectURL(blob);
      image.src = imageUrl;
      image.hidden = false;
      message.hidden = true;
      if (previous) URL.revokeObjectURL(previous);
      describe('live', response.headers.get('X-Emulator-Serial'));
      delay = 850;
    } else {
      const result = await response.json();
      clearFrame();
      describe(result.state, result.serial);
    }
  } catch {
    clearFrame();
    if (!preview.hidden) describe('unavailable', serial.textContent);
  } finally {
    pending = false;
    if (preview.isConnected && !document.hidden) schedule(delay);
  }
}

function schedule(delay = 0) {
  if (timer === undefined && !pending) timer = setTimeout(poll, delay);
}

document.addEventListener('visibilitychange', () => {
  if (!document.hidden && preview.isConnected) schedule();
});

export function emulatorPreview() {
  schedule();
  return preview;
}
