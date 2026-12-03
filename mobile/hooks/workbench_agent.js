import Java from 'frida-java-bridge';

function emit(kind, payload) {
  try {
    payload.ts = Date.now();
    send({ kind: kind, data: payload });
  } catch (e) {}
}

const keylogCallback = new NativeCallback(function (_ssl, linePtr) {
  emit('keylog', { line: linePtr.readCString() });
}, 'void', ['pointer', 'pointer']);

const keylogHooks = new Set();
const writeHooks = new Set();
Process.attachModuleObserver({
  onAdded(module) {
    if (!/ssl|boring|cronet|quic|crypto/i.test(module.name)) return;
    const ctxNew = module.findExportByName('SSL_CTX_new');
    const setKeylog = module.findExportByName('SSL_CTX_set_keylog_callback');
    if (ctxNew !== null && setKeylog !== null && !keylogHooks.has(ctxNew.toString())) {
      const install = new NativeFunction(setKeylog, 'void', ['pointer', 'pointer']);
      Interceptor.attach(ctxNew, {
        onLeave(ctx) {
          if (!ctx.isNull()) install(ctx, keylogCallback);
        },
      });
      keylogHooks.add(ctxNew.toString());
    }

    const sslWrite = module.findExportByName('SSL_write');
    if (sslWrite === null || writeHooks.has(sslWrite.toString())) return;
    Interceptor.attach(sslWrite, {
      onEnter(args) {
        const length = Math.min(args[2].toInt32(), 512);
        if (length <= 0) return;
        const bytes = new Uint8Array(args[1].readByteArray(length));
        const text = String.fromCharCode(...bytes);
        const request = /^(GET|POST|PUT|PATCH|DELETE) (\/\S*) HTTP\/1\.1\r\n/.exec(text);
        if (!request) return;
        const end = text.indexOf('\r\n\r\n');
        const headers = end === -1 ? text.slice(0, text.lastIndexOf('\r\n')) : text.slice(0, end);
        const host = /^Host:[ \t]*([^\s]+)[ \t]*\r?$/im.exec(headers);
        if (!host) return;
        emit('flow', {
          url: 'https://' + host[1] + request[2],
          method: request[1],
          body_preview: end === -1 ? '' : text.slice(end + 4, end + 516),
          http_version: '1.1',
          attribution: 'Frida / Native SSL_write',
        });
      },
    });
    writeHooks.add(sslWrite.toString());
  },
});

function requestBodyPreview(body) {
  if (!body || (typeof body.isOneShot === 'function' && body.isOneShot()) ||
      (typeof body.isDuplex === 'function' && body.isDuplex())) return '';
  const length = Number(body.contentLength());
  if (length < 1 || length > 65536) return '';
  const media = body.contentType();
  if (media && String(media.type()) !== 'text' &&
      !/(?:^|\+)(?:json|xml)$|^x-www-form-urlencoded$/.test(String(media.subtype()))) return '';
  const buffer = Java.use('okio.Buffer').$new();
  body.writeTo(buffer);
  return String(buffer.readUtf8()).slice(0, 512);
}

function appFrame() {
  try {
    const Th = Java.use('java.lang.Thread');
    const st = Th.currentThread().getStackTrace();
    for (let i = 0; i < st.length; i++) {
      const s = st[i].toString();
      if (
        !s.startsWith('java.') &&
        !s.startsWith('android.') &&
        !s.startsWith('dalvik.') &&
        !s.startsWith('com.android.') &&
        !s.startsWith('androidx.') &&
        !s.startsWith('kotlin.') &&
        !s.startsWith('okhttp3.')
      ) {
        return s;
      }
    }
  } catch (e) {}
  return null;
}

function safeHook(clsName, methodName, fn) {
  try {
    const C = Java.use(clsName);
    if (!C[methodName]) return false;
    C[methodName].overloads.forEach(function (ov) {
      ov.implementation = function () {
        return fn.call(this, ov, arguments);
      };
    });
    return true;
  } catch (e) {
    return false;
  }
}

function summarizeVal(v) {
  if (v === null || v === undefined) {
    return { outcome: 'empty', count: 0, preview: null, raw: '' };
  }
  let s = '';
  try {
    if (typeof v.size === 'function') {
      const sz = v.size();
      return { outcome: sz > 0 ? 'obtained' : 'empty', count: sz, preview: 'size=' + sz, raw: '' };
    }
    s = String(v);
  } catch (e) {
    s = '';
  }
  if (!s || s === 'null' || s === '02:00:00:00:00:00') {
    return { outcome: 'empty', count: 0, preview: s || null, raw: '' };
  }
  return { outcome: 'obtained', count: 1, preview: s.slice(0, 80), raw: s.slice(0, 128) };
}

if (Java.available) {
  Java.perform(function () {
    // 1. 设备标识
    ['getDeviceId', 'getImei', 'getMeid', 'getSubscriberId', 'getSimSerialNumber'].forEach(function (m) {
      safeHook('android.telephony.TelephonyManager', m, function (ov, args) {
        try {
          const r = ov.apply(this, args);
          const info = summarizeVal(r);
          emit('read', {
            api: 'TelephonyManager.' + m,
            data_type: 'device_id',
            outcome: info.outcome,
            value_count: info.count,
            value_preview: info.preview,
            raw_value: info.raw,
            app_frame: appFrame(),
          });
          return r;
        } catch (err) {
          emit('read', {
            api: 'TelephonyManager.' + m,
            data_type: 'device_id',
            outcome: 'denied',
            error: String(err).slice(0, 120),
            app_frame: appFrame(),
          });
          throw err;
        }
      });
    });

    safeHook('android.provider.Settings$Secure', 'getString', function (ov, args) {
      const r = ov.apply(this, args);
      if (args.length >= 2 && String(args[1]) === 'android_id') {
        const info = summarizeVal(r);
        emit('read', {
          api: 'Settings.Secure.getString(android_id)',
          data_type: 'android_id',
          outcome: info.outcome,
          value_count: info.count,
          value_preview: info.preview,
          raw_value: info.raw,
          app_frame: appFrame(),
        });
      }
      return r;
    });

    [
      ['android.location.Location', 'getLatitude', 'location'],
      ['android.location.Location', 'getLongitude', 'location'],
      ['android.net.wifi.WifiManager', 'getConnectionInfo', 'wifi_info'],
      ['android.bluetooth.BluetoothAdapter', 'getAddress', 'bluetooth'],
      ['android.app.ActivityManager', 'getRunningAppProcesses', 'installed_apps'],
      ['android.telephony.TelephonyManager', 'getLine1Number', 'phone_info'],
      ['android.os.Build', 'getSerial', 'device_id'],
    ].forEach(function ([cls, method, dataType]) {
      safeHook(cls, method, function (ov, args) {
        const value = ov.apply(this, args);
        const info = cls === 'android.os.Build' && String(value) === 'unknown'
          ? summarizeVal(null) : summarizeVal(value);
        if (method === 'getRunningAppProcesses' && !(info.count > 1)) return value;
        emit('read', {
          api: cls.split('.').pop() + '.' + method,
          data_type: dataType,
          outcome: info.outcome,
          value_count: info.count,
          value_preview: info.preview,
          raw_value: info.raw,
          app_frame: appFrame(),
        });
        return value;
      });
    });

    // 2. 位置与 Wi-Fi
    ['getLastKnownLocation', 'requestLocationUpdates', 'getCurrentLocation'].forEach(function (m) {
      safeHook('android.location.LocationManager', m, function (ov, args) {
        const r = ov.apply(this, args);
        const info =
          m === 'getLastKnownLocation'
            ? summarizeVal(r)
            : { outcome: 'call_only', count: 1, preview: 'subscribed', raw: '' };
        emit('read', {
          api: 'LocationManager.' + m,
          data_type: 'location',
          outcome: info.outcome,
          value_count: info.count,
          value_preview: info.preview,
          raw_value: info.raw,
          app_frame: appFrame(),
        });
        return r;
      });
    });

    ['getMacAddress', 'getSSID', 'getBSSID'].forEach(function (m) {
      safeHook('android.net.wifi.WifiInfo', m, function (ov, args) {
        const r = ov.apply(this, args);
        const info = summarizeVal(r);
        emit('read', {
          api: 'WifiInfo.' + m,
          data_type: 'wifi_info',
          outcome: info.outcome,
          value_count: info.count,
          value_preview: info.preview,
          raw_value: info.raw,
          app_frame: appFrame(),
        });
        return r;
      });
    });

    safeHook('android.net.wifi.WifiManager', 'getScanResults', function (ov, args) {
      const r = ov.apply(this, args);
      const info = summarizeVal(r);
      emit('read', {
        api: 'WifiManager.getScanResults',
        data_type: 'wifi_scan',
        outcome: info.outcome,
        value_count: info.count,
        value_preview: info.preview,
        raw_value: '',
        app_frame: appFrame(),
      });
      return r;
    });

    // 3. 剪贴板 / 应用列表 / 通讯录短信
    safeHook('android.content.ClipboardManager', 'getPrimaryClip', function (ov, args) {
      const r = ov.apply(this, args);
      const info = summarizeVal(r);
      emit('read', {
        api: 'ClipboardManager.getPrimaryClip',
        data_type: 'clipboard',
        outcome: info.outcome,
        value_count: info.count,
        value_preview: info.preview,
        raw_value: info.raw,
        app_frame: appFrame(),
      });
      return r;
    });

    ['getInstalledPackages', 'getInstalledApplications'].forEach(function (m) {
      safeHook('android.app.ApplicationPackageManager', m, function (ov, args) {
        const r = ov.apply(this, args);
        const info = summarizeVal(r);
        emit('read', {
          api: 'PackageManager.' + m,
          data_type: 'installed_apps',
          outcome: info.outcome,
          value_count: info.count,
          value_preview: info.preview,
          raw_value: '',
          app_frame: appFrame(),
        });
        return r;
      });
    });

    safeHook('android.content.ContentResolver', 'query', function (ov, args) {
      const r = ov.apply(this, args);
      try {
        const uri = args.length > 0 && args[0] ? String(args[0]) : '';
        let dtype = null;
        if (uri.indexOf('contacts') >= 0) dtype = 'contacts';
        else if (uri.indexOf('sms') >= 0) dtype = 'sms';
        else if (uri.indexOf('call_log') >= 0) dtype = 'call_log';
        if (dtype) {
          emit('read', {
            api: 'ContentResolver.query',
            data_type: dtype,
            outcome: r ? 'obtained' : 'empty',
            value_count: r ? 1 : 0,
            value_preview: uri.slice(0, 80),
            raw_value: '',
            app_frame: appFrame(),
          });
        }
      } catch (e) {}
      return r;
    });

    // 4. 权限申请与 WebView
    safeHook('android.app.Activity', 'requestPermissions', function (ov, args) {
      try {
        const perms = [];
        if (args.length > 0 && args[0]) {
          for (let i = 0; i < args[0].length; i++) perms.push(String(args[0][i]));
        }
        emit('consent', { signal: 'PERM_REQUEST', permissions: perms });
      } catch (e) {}
      return ov.apply(this, args);
    });

    safeHook('android.webkit.WebView', 'loadUrl', function (ov, args) {
      try {
        const u = args.length > 0 && args[0] ? String(args[0]) : '';
        if (/privacy|policy|agreement|yinsi|xieyi/i.test(u)) {
          emit('consent', { signal: 'POLICY_VIEW', url: u.slice(0, 240) });
        }
        if (u.startsWith('http://') || u.startsWith('https://')) {
          emit('flow', {
            url: u.slice(0, 360),
            method: 'GET',
            attribution: 'Frida / WebView',
          });
        }
      } catch (e) {}
      return ov.apply(this, args);
    });

    // 5. 应用内 HTTP/HTTPS 明文捕获（含完整路径与真实响应码）
    [
      'com.android.okhttp.internal.huc.HttpURLConnectionImpl',
      'com.android.okhttp.internal.huc.DelegatingHttpsURLConnection',
    ].forEach(function (cls) {
      safeHook(cls, 'getResponseCode', function (ov, args) {
        const code = ov.apply(this, args);
        try {
          const u = this.getURL() ? String(this.getURL().toString()) : '';
          const method = this.getRequestMethod ? String(this.getRequestMethod()) : 'GET';
          if (u.startsWith('http://') || u.startsWith('https://')) {
            emit('flow', {
              url: u.slice(0, 360),
              method: method,
              status_code: Number(code),
              attribution: 'Frida / HttpURLConnection',
            });
          }
        } catch (e) {}
        return code;
      });
    });

    safeHook('java.net.URL', 'openConnection', function (ov, args) {
      try {
        const u = String(this.toString());
        if (u.startsWith('http://') || u.startsWith('https://')) {
          emit('flow', {
            url: u.slice(0, 360),
            method: 'GET',
            attribution: 'Frida / java.net.URL',
          });
        }
      } catch (e) {}
      return ov.apply(this, args);
    });

    // 用 Java 弱键关联同一 RequestBody 的不同 Frida 包装对象。
    const bodyPreviews = Java.use('java.util.Collections').synchronizedMap(
      Java.use('java.util.WeakHashMap').$new()
    );
    const JavaString = Java.use('java.lang.String');
    safeHook('okhttp3.Request$Builder', 'method', function (ov, args) {
      const builder = ov.apply(this, args);
      const body = args[1];
      if (args.length === 2 && body && !bodyPreviews.containsKey(body)) {
        try {
          bodyPreviews.put(body, JavaString.$new(requestBodyPreview(body)));
        } catch (err) {
          emit('error', { message: 'OkHttp body preview: ' + String(err) });
        }
      }
      return builder;
    });

    // 响应构建时关联已缓存的请求体，不重复写入已消费的 body。
    safeHook('okhttp3.Response$Builder', 'build', function (ov, args) {
      const resp = ov.apply(this, args);
      try {
        if (resp) {
          const req = resp.request();
          const code = resp.code();
          if (req) {
            const preview = bodyPreviews.get(req.body());
            emit('flow', {
              url: String(req.url().toString()).slice(0, 360),
              method: String(req.method()),
              status_code: Number(code),
              body_preview: preview === null ? '' : String(preview),
              attribution: 'Frida / OkHttp',
            });
          }
        }
      } catch (e) {}
      return resp;
    });

    emit('status', { state: 'armed' });
  });
} else {
  emit('error', { message: 'Java runtime not available in target process' });
}
