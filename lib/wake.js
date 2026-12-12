'use strict';

const net = require('net');

const PUSH_HOST = '120.76.157.6';
const PUSH_PORT = 9093;
const PUSH_USER = 'admin';
const PUSH_PASS = 'admin123';
const APP_ID = '04af1afb503133ff9bc68708f772a999';
const APP_NAME = '365Cam';
const APP_VERSION = 'es.20261022.9.2';

function httpRound(host, port, method, path, body, headers, timeoutMs) {
  return new Promise((resolve, reject) => {
    const bodyBuf = Buffer.from(body === undefined ? '' : JSON.stringify(body), 'utf8');
    const lines = [
      `${method} ${path} HTTP/1.1`,
      `Host: ${host}:${port}`,
      'Connection: Keep-Alive',
      'Accept-Encoding: identity',
      'User-Agent: okhttp/3.11.0',
    ];
    if (body !== undefined) {
      lines.push('Content-Type: application/json; charset=utf-8');
      lines.push(`Content-Length: ${bodyBuf.length}`);
    }
    for (const [k, v] of Object.entries(headers || {})) lines.push(`${k}: ${v}`);
    const req = Buffer.concat([
      Buffer.from(lines.join('\r\n') + '\r\n\r\n', 'utf8'),
      bodyBuf,
    ]);

    const sock = net.connect({ host, port });
    let raw = '';
    let done = false;
    const finish = () => {
      if (done) return;
      done = true;
      clearTimeout(timer);
      try { sock.destroy(); } catch (e) { /* ignore */ }
      const m = /\r\n\r\n([\s\S]*)$/.exec(raw);
      let bodyStr = m ? m[1] : '';
      if (/transfer-encoding:\s*chunked/i.test(raw)) {
        let out = '';
        const re = /\r\n([0-9a-fA-F]+)\r\n/g;
        let mm;
        const src = '\r\n' + bodyStr;
        while ((mm = re.exec(src)) !== null) {
          const len = parseInt(mm[1], 16);
          if (!len) break;
          const start = mm.index + mm[0].length;
          out += src.substr(start, len);
          re.lastIndex = start + len + 2;
        }
        bodyStr = out || bodyStr;
      }
      const code = /^HTTP\/1\.[01] (\d+)/.exec(raw);
      resolve({ status: code ? +code[1] : 0, body: bodyStr, raw });
    };
    const timer = setTimeout(finish, timeoutMs || 6000);
    sock.setTimeout(timeoutMs || 6000);
    sock.on('timeout', finish);
    sock.on('error', (e) => { done = true; clearTimeout(timer); reject(new Error('push: ' + e.message)); });
    sock.on('data', (d) => {
      raw += d.toString('utf8');
      if (/transfer-encoding:\s*chunked/i.test(raw) && /\r\n0\r\n\r\n?\s*$/.test(raw)) finish();
      else if (!/transfer-encoding:\s*chunked/i.test(raw)) {
        const cl = /content-length:\s*(\d+)/i.exec(raw);
        const m = /\r\n\r\n([\s\S]*)$/.exec(raw);
        if (cl && m && m[1].length >= +cl[1]) finish();
      }
    });
    sock.on('close', finish);
    sock.on('connect', () => sock.write(req));
  });
}

async function wakeCamera(opts) {
  const log = opts.log || (() => {});
  const did = String(opts.did || '').toUpperCase().replace(/[^A-Z0-9]/g, '');
  const pretty = did.replace(/^([A-Z]+?)(\d+)([A-Z]+)$/, '$1-$2-$3');
  const out = { steps: [] };

  const login = await httpRound(PUSH_HOST, PUSH_PORT, 'POST', '/push/login',
    { userName: PUSH_USER, passwd: PUSH_PASS });
  let token = '';
  try { token = JSON.parse(login.body).result || ''; } catch (e) { /* ignore */ }
  out.steps.push({ call: '/push/login', status: login.status, token });
  log('info', `push login -> HTTP ${login.status}, token ${token || '(none)'}`);
  if (!token) throw new Error('push login failed: ' + login.body.slice(0, 120));

  const auth = { Authorization: token };

  const reg = await httpRound(PUSH_HOST, PUSH_PORT, 'POST', '/push/regAdd/app', {
    p2pId: pretty,
    phoneModel: 'android-es',
    appId: APP_ID,
    openCount: '1',
    appVersion: APP_VERSION,
    appName: APP_NAME,
  }, auth);
  out.steps.push({ call: '/push/regAdd/app', status: reg.status, body: reg.body.slice(0, 200) });
  log('info', `push regAdd/app -> HTTP ${reg.status} ${reg.body.replace(/\s+/g, ' ').slice(0, 120)}`);

  const dev = await httpRound(PUSH_HOST, PUSH_PORT, 'POST', '/push/dev/add', {
    phoneType: 'fcm',
    devId: pretty,
    devKey: opts.devKey || '',
    devName: pretty,
    phoneKey: pretty + 'android',
    platformType: 'android',
    pushParameter: JSON.stringify({
      app_name: APP_NAME,
      fcm_token_push: opts.fcmToken ||
        'cam365-node-wake:APA91bCam365NodeZeroDependencyWakeTokenNoFCMxxxx',
    }),
  }, auth);
  out.steps.push({ call: '/push/dev/add', status: dev.status, body: dev.body.slice(0, 200) });
  log('info', `push dev/add -> HTTP ${dev.status} ${dev.body.replace(/\s+/g, ' ').slice(0, 120)}`);

  out.ok = reg.status === 200 && dev.status === 200;
  return out;
}

module.exports = { wakeCamera, PUSH_HOST, PUSH_PORT, httpRound };
