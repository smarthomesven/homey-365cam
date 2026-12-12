'use strict';
const dgram = require('dgram');
const os = require('os');
const { EventEmitter } = require('events');

const XOR1_TABLE = Buffer.from(
  '7c9ce84a13dedcb22f2123e4307b3d8cbc0b270c3cf79ae7087196009785efc11fc4dba1c2ebd901faba3b05b81587832872d18b5ad6da9358feaacc6e1bf0a3' +
  '88ab43c00db545384f502266207f075b14981d9ba72ab9a8cbf1fc4947063eb10e043a945eee541134dd4df9ecc7c9e3781a6f706ba4bda95dd5f8e5bb26af42' +
  '37d8e1020aae5f1cc573094e6924906d12b319ad748a2940f52dbea559e0f479d24bce8982488425c6912ba2fb8fe9a6b09e3f65f603312eac0f952c5ced39b73' +
  '36c567eb4a0fd7a815351868d9f77ff6a80dfe2bf10d775645776f355cdd0c818e6364162cf99f2324c67606192cad3ea637d16b68ed46835c3529d46441e17',
  'hex'
);

function mangleKey(psk) {
  const k = [0, 0, 0, 0];
  const b = Buffer.from(String(psk), 'latin1');
  const n = Math.min(b.length, 20);
  for (let i = 0; i < n; i++) {
    const c = b[i];
    k[0] = (k[0] + c) & 0xff;
    k[1] = (k[1] - c) & 0xff;
    k[2] = (k[2] + ((c / 3) | 0)) & 0xff;
    k[3] = (k[3] ^ c) & 0xff;
  }
  return Buffer.from(k);
}

class Xor1 {
  constructor(key) {
    this.key = Buffer.isBuffer(key) ? Buffer.from(key) : mangleKey(key);
  }
  _ks(prev) { return XOR1_TABLE[(this.key[prev & 3] + prev) & 0xff]; }
  decode(buf) {
    const out = Buffer.allocUnsafe(buf.length);
    let prev = 0;
    for (let i = 0; i < buf.length; i++) {
      out[i] = buf[i] ^ this._ks(prev);
      prev = buf[i];
    }
    return out;
  }
  encode(buf) {
    const out = Buffer.allocUnsafe(buf.length);
    let prev = 0;
    for (let i = 0; i < buf.length; i++) {
      out[i] = buf[i] ^ this._ks(prev);
      prev = out[i];
    }
    return out;
  }
}

const PSK_BY_PREFIX = {
  // "camera" network family (this app's default for DGO*/DBG cameras)
  DGB: 'camera', DBG: 'camera', DGO: 'camera', DGGA: 'camera', DGHA: 'camera',
  DGHG: 'camera', DGKA: 'camera', DGKB: 'camera', DGKC: 'camera',
  DGOA: 'camera', DGOB: 'camera', DGOC: 'camera', DGOD: 'camera',
  DGOE: 'camera', DGOF: 'camera', DGOG: 'camera', DGOH: 'camera',
  DGOI: 'camera', DGOJ: 'camera', DGOK: 'camera', KLXA: 'camera',
  NMSA: 'camera', NMSB: 'camera', NMSZ: 'camera', PETA: 'camera',
  PETAA: 'camera', XIOTA: 'camera', XIOTB: 'camera', XIOTC: 'camera',
  XIOTD: 'camera', XIOTE: 'camera', XIOTF: 'camera', DGTA: 'camera',
  RMUSRT: 'camera', YWC: 'camera', CSTWO: 'camera', CYONE: 'camera',
  CYTWO: 'camera', HQTWO: 'camera', CSONE: 'camera',
  // "SHIX" network family (this app's own prefix family)
  ABC: 'SHIX', ABCF: 'SHIX', DDD: 'SHIX', EEE: 'SHIX', FFF: 'SHIX',
  HBW: 'SHIX', NNN: 'SHIX', PIXA: 'SHIX', PIXB: 'SHIX', PIXC: 'SHIX',
  PIXD: 'SHIX', XIAODOU: 'SHIX', AAA: 'SHIX',
  // other networks present in this app's libobject_jni.so
  ACCQ: '@@@@....', ACCR: '@@@@....', ACCS: '@@@@....', BCCQ: '@@@@....',
  VMA: 'VMSV', VMP: 'VMSV', VMS: 'VMSV', VMV: 'VMSV',
  FYIOT: 'FERRY@88', FYPPCS: 'FERRY@88', FYRTOS: 'FERRY@88',
  PPIL: 'mycamera', PPLL: 'mycamera', PPSL: 'mycamera',
  LIUX: 'Deng123abc', PIR: 'Deng123abc', TUT: 'Deng123abc',
  DUNIOTA: 'Duncom', NANOIOT: 'Duncom',
  AYS: 'JX20130716', XYX: 'JX20130716',
  THPC: 'hyWHzyhtzH', THC: 'hyWHzyhtzH', TH: 'hyWHzyhtzH',
  JYDGZ: 'JYDGAOZHANP2P', XGAK: 'SZGMBESTER',
};

const SERVERS_BY_PSK = {
  camera: [
    ['43.130.0.121', '43.134.68.25', '121.37.9.157'],
    ['3.10.99.101', '139.9.86.167', '3.227.45.161'],
    ['1.14.251.78', '43.157.66.246', '43.153.72.121'],
  ],
  SHIX: [['8.129.214.91', '8.131.242.166', '101.32.177.97']],
  mycamera: [['161.117.250.69', '47.254.78.154', '47.106.133.26']],
  'Deng123abc': [['13.251.66.176', '3.136.54.130', '35.157.73.213']],
  'JX20130716': [['18.207.15.125', '47.112.157.68', '13.113.147.222']],
  VMSV: [['42.194.212.215', '49.51.247.196', '43.129.235.161']],
  'FERRY@88': [['82.157.11.249', '119.91.221.39', '1.13.184.137']],
};

const SN_GROUP_BY_PREFIX = { DGOC: 0, DBG: 1 };

const MSG = {
  HELLO: 0x00, HELLO_ACK: 0x01,
  P2P_REQ: 0x20, P2P_REQ_ACK: 0x21,
  LAN_SEARCH: 0x30, LAN_NOTIFY: 0x31,
  PUNCH_TO: 0x40,
  PUNCH_PKT: 0x41, P2P_RDY: 0x42, P2P_RDY_ACK: 0x43,
  RLY_LIST_REQ: 0x67,
  RLY_LIST: 0x69,
  RLY_STAT: 0x28,
  RLY_REQ: 0x80, RLY_REQ_ACK: 0x81,
  RLY_HELLO: 0x70, RLY_HELLO_ACK: 0x71,
  RLY_PORT: 0x72, RLY_PORT_ACK: 0x73,
  RLY_TO: 0x82,
  RLY_PKT: 0x83,
  RLY_RDY: 0x84,
  DRW: 0xd0, DRW_ACK: 0xd1,
  P2P_ALIVE: 0xe0, P2P_ALIVE_ACK: 0xe1,
  CLOSE: 0xf0,
};

const RLY_CAM_ONLINE = 0x01000000;

const LAN_PORT = 32108;
const SN_PORT = 32100;
const SN_PORTS = [32100, 32101, 32102];
const RLY_CTRL_PORT = 10000;

const RESPONSE_CMD = {
  100: [128],
  101: [101],
  102: [102],
  103: [1, 101],
  111: [111],
  1001: [1001, 128],
  120: [120],
  9000: [9000],
};

function matchesResponse(reqCmd, rspCmd) {
  if (reqCmd === undefined || rspCmd === undefined) return false;
  if (rspCmd === reqCmd) return true;
  return (RESPONSE_CMD[reqCmd] || []).includes(rspCmd);
}

function didBlock(did) {
  const s = String(did).toUpperCase().replace(/[^A-Z0-9]/g, '');
  const m = /^([A-Z]+?)(\d+)([A-Z]+)$/.exec(s);
  if (!m) throw new Error(`Invalid DID: ${did}`);
  const [, prefix, serial, check] = m;
  const b = Buffer.alloc(20);
  Buffer.from(prefix, 'ascii').copy(b, 0, 0, 4);
  b.writeBigUInt64BE(BigInt(serial), 4);
  Buffer.from(check, 'ascii').copy(b, 12, 0, 8);
  return b;
}

function didPrefix(did) {
  const s = String(did).toUpperCase().replace(/[^A-Z0-9]/g, '');
  const m = /^([A-Z]+?)\d+[A-Z]+$/.exec(s);
  return m ? m[1] : null;
}

function pskForDid(did) {
  const p = didPrefix(did) || '';
  if (PSK_BY_PREFIX[p]) return PSK_BY_PREFIX[p];
  for (let l = Math.min(p.length, 7); l >= 2; l--) {
    if (PSK_BY_PREFIX[p.slice(0, l)]) return PSK_BY_PREFIX[p.slice(0, l)];
  }
  return 'camera';
}

function pkt(type, payload) {
  const p = payload || Buffer.alloc(0);
  const h = Buffer.alloc(4);
  h[0] = 0xf1; h[1] = type; h.writeUInt16BE(p.length, 2);
  return Buffer.concat([h, p]);
}

function endpointBuf(port, address) {
  const b = Buffer.alloc(16);
  b.writeUInt16BE(2, 0);
  b.writeUInt16LE((port | 0) & 0xffff, 2);
  const p = String(address || '0.0.0.0').split('.').map(Number);
  if (p.length === 4 && p.every((x) => x >= 0 && x <= 255)) {
    b[4] = p[3]; b[5] = p[2]; b[6] = p[1]; b[7] = p[0];
  }
  return b;
}

function parseEndpoint(p) {
  if (!p || p.length < 8) return null;
  return {
    family: p.readUInt16BE(0),
    port: p.readUInt16LE(2),
    address: `${p[7]}.${p[6]}.${p[5]}.${p[4]}`,
  };
}

function bestLocalIp() {
  for (const ifs of Object.values(os.networkInterfaces())) {
    for (const i of ifs || []) {
      if (i.family === 'IPv4' && !i.internal) return i.address;
    }
  }
  return '127.0.0.1';
}

function p2pReqPayload(did, clientPort, clientIp) {
  return Buffer.concat([didBlock(did), endpointBuf(clientPort || 0, clientIp || bestLocalIp())]);
}

function rlyPktPayload(id, did, flags) {
  const b = Buffer.alloc(28);
  b.writeUInt32BE((id | 0) >>> 0, 0);
  didBlock(did).copy(b, 4);
  b.writeUInt32BE((flags | 0) >>> 0, 24);
  return b;
}

function parseRlyPkt(p) {
  if (!p || p.length < 28) return null;
  return {
    id: p.readUInt32BE(0),
    did: p.subarray(4, 24),
    flags: p.readUInt32BE(24),
  };
}

function rlyReqPayload(did, mediaPort, relayIp, mediaId) {
  const id = Buffer.alloc(4);
  id.writeUInt32BE((mediaId | 0) >>> 0, 0);
  return Buffer.concat([didBlock(did), endpointBuf(mediaPort, relayIp), id]);
}

function parseRelayList(payload) {
  const out = [];
  if (payload.length < 4) return out;
  const count = Math.min(payload.readUInt32LE(0), 64);
  for (let i = 0; i < count; i++) {
    const off = 4 + i * 16;
    if (off + 16 > payload.length) break;
    const ep = parseEndpoint(payload.subarray(off, off + 16));
    if (ep && ep.port && ep.address !== '0.0.0.0') out.push(ep);
  }
  const seen = new Set();
  return out.filter((e) => {
    const k = `${e.address}:${e.port}`;
    if (seen.has(k)) return false;
    seen.add(k);
    return true;
  });
}

function drwFrame(channel, idx, data) {
  const sub = Buffer.alloc(4);
  sub[0] = 0xd1; sub[1] = channel; sub.writeUInt16BE(idx & 0xffff, 2);
  return pkt(MSG.DRW, Buffer.concat([sub, data]));
}

function drwAckFrame(channel, idxs) {
  const p = Buffer.alloc(4 + idxs.length * 2);
  p[0] = 0xd1; p[1] = channel; p.writeUInt16BE(idxs.length, 2);
  idxs.forEach((v, i) => p.writeUInt16BE(v & 0xffff, 4 + i * 2));
  return pkt(MSG.DRW_ACK, p);
}

function parseDrwAck(payload) {
  if (payload.length < 4) return [];
  const count = Math.min(payload.readUInt16BE(2), 512);
  const out = [];
  for (let i = 0; i < count && 4 + i * 2 + 2 <= payload.length; i++) {
    out.push(payload.readUInt16BE(4 + i * 2));
  }
  return out;
}

function ctrlFrame(objOrString) {
  const j = Buffer.from(typeof objOrString === 'string' ? objOrString : JSON.stringify(objOrString), 'latin1');
  const h = Buffer.alloc(8);
  Buffer.from('060aa080', 'hex').copy(h, 0);
  h.writeUInt32LE(j.length, 4);
  return Buffer.concat([h, j]);
}

function extractJsons(data) {
  const s = data.toString('latin1');
  const out = [];
  let i = s.indexOf('{');
  while (i >= 0) {
    let depth = 0, inStr = false, esc = false, end = -1;
    for (let j = i; j < s.length; j++) {
      const c = s[j];
      if (esc) { esc = false; continue; }
      if (c === '\\') { esc = true; continue; }
      if (c === '"') { inStr = !inStr; continue; }
      if (inStr) continue;
      if (c === '{') depth++;
      else if (c === '}') { if (--depth === 0) { end = j; break; } }
    }
    if (end < 0) break;
    const text = s.slice(i, end + 1).replace(/\0/g, '').trim();
    try { out.push(JSON.parse(text)); } catch (e) { /* not JSON */ }
    i = s.indexOf('{', end + 1);
  }
  return out;
}

function isPrivateIp(a) {
  return /^10\./.test(a) || /^192\.168\./.test(a) || /^127\./.test(a) ||
    /^172\.(1[6-9]|2\d|3[01])\./.test(a);
}

const AV_MAGIC = Buffer.from('55aa15a8', 'hex');
const CODEC_MJPEG = 0x03;
const CODEC_ADPCM = 0x08;

function subnetBroadcasts(extra) {
  const out = new Set(['255.255.255.255']);
  for (const ifs of Object.values(os.networkInterfaces())) {
    for (const i of ifs || []) {
      if (i.family === 'IPv4' && !i.internal) {
        const p = i.address.split('.');
        out.add(`${p[0]}.${p[1]}.${p[2]}.255`);
      }
    }
  }
  (extra || []).forEach((b) => b && out.add(b));
  return [...out];
}

function snStatusInfo(st) {
  const top = (st >>> 24) & 0xff;
  if (top === 0x00) return { online: true, what: 'camera ONLINE here' };
  if (top === 0xfe) return { online: false, what: 'camera valid but OFFLINE (battery asleep?)' };
  if (top === 0xff) return { online: false, what: 'invalid DID' };
  if (top === 0xfd) return { online: false, what: 'DID not served by this cluster' };
  return { online: false, what: `status 0x${(st >>> 0).toString(16)}` };
}

const CLOUD_ROUND_MS = 1000;
const MEDIA_PUMP_MS = 800;
const ESCALATE_MS = 20000;
const RLY_REQ_MS = 120;
const RLY_REQ_FAST = 14;

class Camera365 extends EventEmitter {
  constructor(opts = {}) {
    super();
    if (!opts.did) throw new Error('opts.did is required');
    this.did = String(opts.did).toUpperCase().replace(/[^A-Z0-9]/g, '');
    this.user = opts.user || 'admin';
    this.password = opts.password !== undefined ? opts.password : '6666';
    this.psk = opts.psk || pskForDid(this.did);
    this.key = mangleKey(this.psk);
    this.autoKey = opts.autoKey !== false;
    this.lanOnly = !!opts.lanOnly;
    this.bcast = opts.bcast || [];
    this.connectTimeout = opts.connectTimeout || 30000;
    this.log = opts.log || (() => {});

    let servers = opts.servers || SERVERS_BY_PSK[this.psk] || SERVERS_BY_PSK.camera;
    if (servers.length && !Array.isArray(servers[0])) servers = [servers];
    this.serverGroups = servers.filter(Array.isArray);
    this.serverList = servers.flat().map((s) => String(s || '').trim()).filter(Boolean);

    this.xor = new Xor1(this.key);
    this._sock = null;
    this._sockPort = 0;
    this._localIp = bestLocalIp();
    this._cam = null;
    this._viaRelay = null;
    this._sessionUp = false;
    this._txIdx = 0;
    this._recv = new Map();
    this._ackPending = new Map();
    this._ctrlQueue = [];
    this._ctrlInFlight = null;
    this._videoBuf = Buffer.alloc(0);
    this._latestJpeg = null;
    this._latestJpegAt = 0;
    this._frameCount = 0;
    this._keepAliveTimer = null;
    this._lanTimer = null;
    this._cloudTimer = null;
    this._watchdogTimer = null;
    this._ackTimer = null;
    this._mediaTimer = null;
    this._lastCamRx = 0;
    this._lastKeepalive = 0;
    this._pendingCmds = new Map();
    this._keyCandidates = this._buildKeyCandidates();
    this._closing = false;
    this.status = 'idle';

    this._snStatus = new Map();
    this._snStun = new Map();
    this._camEpBySn = new Map();
    this._camRelayPort = new Map();
    this._relays = new Map();
    this._activeRelay = null;
    this._portRelayKey = null;
    this._rlyReqTimer = null;
    this._rlyReqRelayKey = null;
    this._rlyReqRounds = 0;
    this._rounds = 0;
    this._rlyListAt = 0;
    this._mediaAnnounced = 0;
  }

  _buildKeyCandidates() {
    const seen = new Map();
    const add = (k, tag) => {
      const hex = k.toString('hex');
      if (!seen.has(hex)) seen.set(hex, { key: k, tag });
    };
    add(this.key, `psk:${this.psk}`);
    add(mangleKey('SSD@cs2-network.'), 'psk:cs2-default');
    for (const psk of ['camera', 'mycamera', 'SHIX', 'cs2p2p']) add(mangleKey(psk), `psk:${psk}`);
    return [...seen.values()];
  }

  _setStatus(s) {
    if (this.status !== s) { this.status = s; this.emit('status', s); }
  }

  _isSnPort(port) { return port === SN_PORT || port === 32101 || port === 32102; }

  _roundServers() {
    if (this.serverGroups.length !== SERVERS_BY_PSK.camera.length) return this.serverList;
    const grp = SN_GROUP_BY_PREFIX[didPrefix(this.did)];
    if (grp === undefined) {
      const online = [...this._snStatus.entries()].filter(([, st]) => (st >>> 24) === 0).map(([ip]) => ip);
      return online.length ? online : this.serverList;
    }
    const set = new Set(this.serverGroups[grp]);
    for (const [ip, st] of this._snStatus) if ((st >>> 24) === 0) set.add(ip);
    return [...set];
  }

  _candScore(ep) {
    const a = ep.address;
    if (a === '127.0.0.1' || a === 'localhost') return 4;
    for (const ifs of Object.values(os.networkInterfaces())) {
      for (const i of ifs || []) {
        if (i.family !== 'IPv4' || i.internal) continue;
        if (i.address === a) return 4;
        const n = i.address.split('.').slice(0, 3).join('.');
        if (a.startsWith(n + '.')) return 3;
      }
    }
    if (isPrivateIp(a)) return 2;
    return 1;
  }

  async connect() {
    if (this._sessionUp) return;
    this._closing = false;
    await new Promise((resolve, reject) => {
      this._sock = dgram.createSocket({ type: 'udp4', reuseAddr: true });
      this._sock.once('error', reject);
      this._sock.bind(() => {
        try { this._sock.setBroadcast(true); } catch (e) { this.log('warn', 'setBroadcast failed', e.message); }
        this._sockPort = this._sock.address().port;
        resolve();
      });
    });
    this._sock.on('message', (buf, rinfo) => this._onPacket(buf, rinfo));

    this._setStatus('searching');
    this._sendLanSearch();
    this._lanTimer = setInterval(() => {
      if (!this._sessionUp && !this._closing) this._sendLanSearch();
    }, 600);

    if (!this.lanOnly) {
      this._cloudRound();
      this._cloudTimer = setInterval(() => {
        if (!this._sessionUp && !this._closing) this._cloudRound();
      }, CLOUD_ROUND_MS);
    }

    this._keepAliveTimer = setInterval(() => this._keepAlive(), 1000);
    this._ackTimer = setInterval(() => this._flushAcks(), 400);
    this._mediaTimer = setInterval(() => this._mediaPump(), MEDIA_PUMP_MS);
    this._watchdogTimer = setInterval(() => {
      if (this._sessionUp && Date.now() - this._lastCamRx > 6000) {
        this.log('warn', 'camera quiet — tearing down session (battery cams sleep)');
        this._resetSession('watchdog');
      }
    }, 1000);

    return new Promise((resolve, reject) => {
      const t = setTimeout(() => {
        cleanup();
        this.stop();
        reject(new Error(`timeout connecting to ${this.did} ` +
          `(${this._diagHint() || 'is it powered on / reachable?'})`));
      }, this.connectTimeout);
      const onUp = () => { cleanup(); resolve(); };
      const cleanup = () => {
        clearTimeout(t);
        this.removeListener('session', onUp);
      };
      this.once('session', onUp);
    });
  }

  _diagHint() {
    if (this._snStatus.size === 0)
      return 'no supernode responded — inbound UDP is likely blocked by a local firewall / VPN';
    if ([...this._snStatus.values()].some((s) => (s >>> 24) === 0)) {
      if (this._mediaAnnounced || this._relays.size === 0)
        return this._mediaAnnounced
          ? 'camera is registered at the supernodes but never joined the vendor relay (battery camera asleep — wake it with the mobile app and re-run)'
          : 'camera is registered at the supernodes but never joined the vendor relay (battery camera asleep — wake it with the mobile app, keep the live view open, and re-run)';
      return 'camera is registered at the supernodes but the vendor relay never announced a media session for it';
    }
    if ([...this._snStatus.values()].some((s) => (s >>> 24) === 0xfe))
      return 'supernode says: camera is OFFLINE (battery flat / asleep?)';
    if ([...this._snStatus.values()].every((s) => ((s >>> 24) === 0xfd || (s >>> 24) === 0xff)))
      return 'supernodes do not know this DID — wrong DID or camera never registered';
    if (this._relays.size > 0)
      return 'relay list received but no relay answered — outbound UDP to port 10000 blocked?';
    return '';
  }

  _sendLanSearch() {
    const p = pkt(MSG.LAN_SEARCH);
    for (const b of subnetBroadcasts(this.bcast)) {
      this._send({ address: b, port: LAN_PORT }, p);
    }
    this.log('net', `lan search -> :${LAN_PORT}`);
  }

  _cloudRound() {
    this._rounds++;
    const targets = this._roundServers();
    const hello = pkt(MSG.HELLO);
    const req = pkt(MSG.P2P_REQ, p2pReqPayload(this.did, this._sockPort, this._localIp));

    if (this._rounds === 1 || this._rounds % 5 === 0) {
      for (const ip of targets) this._send({ address: ip, port: SN_PORT }, hello);
    }
    for (const ip of targets) {
      for (const port of SN_PORTS) this._send({ address: ip, port }, req);
    }
    if (this._rounds === 1 || this._rounds % 4 === 0) {
      this._rlyListAt = Date.now();
      const rlyListReq = pkt(MSG.RLY_LIST_REQ, didBlock(this.did));
      for (const ip of targets) this._send({ address: ip, port: SN_PORT }, rlyListReq);
    }

    const tell = this._rlyReqRelayKey ? this._relays.get(this._rlyReqRelayKey) : null;
    if (tell && tell.mediaId && !tell.ready && !this._sessionUp && !this._rlyReqTimer) {
      this._sendRlyReq(tell);
    }

    const targetsPunch = new Set();
    for (const ep of this._camEpBySn.values()) {
      for (let d = -3; d <= 3; d++) {
        const port = ep.port + d;
        if (port > 0 && port < 65536) targetsPunch.add(`${ep.address}:${port}`);
      }
    }
    const punchRound = () => {
      const punch = pkt(MSG.PUNCH_PKT, didBlock(this.did));
      for (const t of targetsPunch) {
        const [address, port] = t.split(':');
        this._send({ address, port: +port }, punch);
      }
    };
    punchRound();
    setTimeout(() => { if (!this._sessionUp) punchRound(); }, 300);
    if (targetsPunch.size) {
      this.emit('punch', [...targetsPunch].map((t) => {
        const [address, port] = t.split(':');
        return { address, port: +port };
      }));
    }

    this._relayMaintain();
  }

  _relayMaintain() {
    for (const r of this._relays.values()) {
      const dst = { address: r.ip, port: r.ctrlPort };
      if (!r.helloAck) {
        if (r.helloTries < 6 && (!r.helloAt || Date.now() - r.helloAt > 1200)) {
          r.helloAt = Date.now();
          r.helloTries++;
          this._send(dst, pkt(MSG.RLY_HELLO));
        }
      }
    }
  }

  _mediaPump() {
    if (this._sessionUp || !this._sock || this._closing) return;
    let target = this._portRelayKey ? this._relays.get(this._portRelayKey) : null;
    if (target && target.ready) target = null;
    if (target && !target.helloAck) target = null;
    if (target && target.mediaId && Date.now() - (target.allocAt || 0) > ESCALATE_MS) target = null;
    if (!target) {
      for (const r of this._relays.values()) {
        if (r.helloAck && !r.mediaId && !r.ready) { target = r; break; }
      }
      if (target) {
        this._portRelayKey = `${target.ip}:${target.ctrlPort}`;
        this._askMediaPort(target);
      }
    }
    const active = this._portRelayKey ? this._relays.get(this._portRelayKey) : null;
    if (!active) return;
    if (active.helloAck && !active.mediaId) {
      if (active.portAt && Date.now() - active.portAt > 3000 && active.portTries < 4) {
        active.portAt = 0;
        this._askMediaPort(active);
      }
      return;
    }
    if (active.ready) return;
    if (Date.now() - (active.mediaAt || 0) < MEDIA_PUMP_MS - 50) return;
    this._registerMedia(active);
  }

  _addRelay(ip, ctrlPort, id) {
    const key = `${ip}:${ctrlPort || RLY_CTRL_PORT}`;
    let r = this._relays.get(key);
    if (!r) {
      r = {
        ip,
        ctrlPort: ctrlPort || RLY_CTRL_PORT,
        ids: new Set(),
        helloAck: false, helloAt: 0, helloTries: 0,
        mediaId: 0, mediaPort: 0, mediaAt: 0, allocAt: 0,
        portAt: 0, portTries: 0,
        ready: false, camJoined: false,
      };
      this._relays.set(key, r);
      this.log('info', `relay discovered: ${ip}:${r.ctrlPort}`);
    } else if (ctrlPort) {
      r.ctrlPort = ctrlPort;
    }
    if (id) r.ids.add(id >>> 0);
    this.emit('relaylist', { address: ip, ctrlPort: r.ctrlPort, id: id || 0 });
    return r;
  }

  _relayFor(address, port) {
    for (const r of this._relays.values()) {
      if (r.ip !== address) continue;
      if (port === r.ctrlPort || (r.mediaPort && port === r.mediaPort)) return r;
    }
    return null;
  }

  _relayCtrlAnnounce(ip, ctrlPort, id) {
    const key = `${ip}:${ctrlPort || RLY_CTRL_PORT}`;
    const existing = this._relays.get(key);
    const fresh = !existing || !existing.ids.has(id >>> 0);
    const r = this._addRelay(ip, ctrlPort, id);
    if (fresh && id) {
      const dst = { address: ip, port: r.ctrlPort };
      for (let i = 0; i < 4; i++) {
        this._send(dst, pkt(MSG.RLY_PKT, rlyPktPayload(id, this.did, 0)));
      }
      this.log('net', `relay ${ip}:${r.ctrlPort}: registered with SN id 0x${(id >>> 0).toString(16)} (x4)`);
      if (!r.helloAck && (!r.helloAt || Date.now() - r.helloAt > 1200)) {
        r.helloAt = Date.now();
        r.helloTries++;
        this._send(dst, pkt(MSG.RLY_HELLO));
      }
    }
    return r;
  }

  _relayMediaAnnounce(ip, port, id) {
    let r = null;
    for (const v of this._relays.values()) {
      if (v.ip !== ip) continue;
      if (v.mediaId === (id >>> 0) || v.mediaPort === port || (!v.mediaId && !v.mediaPort)) { r = v; break; }
    }
    if (!r) r = this._relays.get(`${ip}:${RLY_CTRL_PORT}`) || this._addRelay(ip, RLY_CTRL_PORT, 0);
    r.mediaId = id >>> 0;
    r.mediaPort = port;
    if (!r.allocAt) r.allocAt = Date.now();
    this._mediaAnnounced++;
    this.emit('relay', { relay: ip, ctrlPort: r.ctrlPort, stage: 'announce', port, id: r.mediaId });
    this.log('info', `SN announced media endpoint ${ip}:${port} (id 0x${(id >>> 0).toString(16)})`);
    this._registerMedia(r);
  }

  _registerMedia(r) {
    if (!r.ip || !r.mediaId || !r.mediaPort) return;
    r.mediaAt = Date.now();
    const dst = { address: r.ip, port: r.mediaPort };
    for (let i = 0; i < 4; i++) {
      this._send(dst, pkt(MSG.RLY_PKT, rlyPktPayload(r.mediaId, this.did, 0)));
    }
  }

  _askMediaPort(r) {
    if (!r.ip || r.mediaId || r.portAt) return;
    r.portAt = Date.now();
    r.portTries++;
    this.log('net', `RLY_PORT -> ${r.ip}:${r.ctrlPort}`);
    this.emit('relay', { relay: r.ip, ctrlPort: r.ctrlPort, stage: 'portreq' });
    this._send({ address: r.ip, port: r.ctrlPort }, pkt(MSG.RLY_PORT));
  }

  _startRlyReq(relay) {
    if (!relay || !relay.ip || !relay.mediaId || !relay.mediaPort) return;
    this._stopRlyReq();
    this._rlyReqRelayKey = `${relay.ip}:${relay.ctrlPort}`;
    this._rlyReqRounds = 0;
    this._sendRlyReq(relay);
    const round = () => {
      const r = this._relays.get(this._rlyReqRelayKey);
      if (this._sessionUp || this._closing || !r || !r.mediaId || r.ready ||
          this._rlyReqRounds >= RLY_REQ_FAST) {
        this._stopRlyReq();
        return;
      }
      this._sendRlyReq(r);
    };
    this._rlyReqTimer = setInterval(round, RLY_REQ_MS);
  }

  _sendRlyReq(r) {
    this._rlyReqRounds++;
    const p = pkt(MSG.RLY_REQ, rlyReqPayload(this.did, r.mediaPort, r.ip, r.mediaId));
    for (const ip of this._roundServers()) this._send({ address: ip, port: SN_PORT }, p);
    if (this._rlyReqRounds === 1) {
      this.log('net', `RLY_REQ -> ${this._roundServers().join(', ')}: camera, join ${r.ip}:${r.mediaPort} (id 0x${(r.mediaId >>> 0).toString(16)})`);
      this.emit('relay', { relay: r.ip, ctrlPort: r.ctrlPort, stage: 'rlyreq', port: r.mediaPort, id: r.mediaId });
    }
  }

  _stopRlyReq() {
    if (this._rlyReqTimer) { clearInterval(this._rlyReqTimer); this._rlyReqTimer = null; }
  }

  _keepAlive() {
    if (!this._cam || this._closing) return;
    if (this._viaRelay) {
      if (Date.now() - this._lastCamRx > 5000 &&
          Date.now() - (this._lastKeepalive || 0) > 8000) {
        this._lastKeepalive = Date.now();
        const r = this._relayFor(this._viaRelay.address, this._viaRelay.port);
        if (r && r.ready) {
          this._send(this._cam, pkt(MSG.RLY_PKT, rlyPktPayload(r.mediaId, this.did, 0)));
          this._send(this._cam, pkt(MSG.RLY_PKT, rlyPktPayload(r.mediaId, this.did, 0)));
        }
      }
    } else {
      this._sendCam(pkt(MSG.P2P_ALIVE));
    }
  }

  _send(dst, raw) {
    if (!this._sock) return;
    const enc = this.xor.encode(raw);
    this._sock.send(enc, dst.port, dst.address);
    this.log('tx', `${dst.address}:${dst.port}`, `type=0x${raw[1].toString(16)}`, raw.length);
  }

  _sendCam(raw) { if (this._cam) this._send(this._cam, raw); }

  _resetSession(why) {
    const wasUp = this._sessionUp;
    this._cam = null;
    this._viaRelay = null;
    this._sessionUp = false;
    if (this._ctrlInFlight) {
      clearTimeout(this._ctrlInFlight.timer);
      this._ctrlInFlight = null;
    }
    this._ctrlQueue.length = 0;
    this._recv = new Map();
    this._ackPending = new Map();
    this._videoBuf = Buffer.alloc(0);
    this._pendingCmds.forEach((p) => clearTimeout(p.timer) || p.reject(new Error('session reset: ' + why)));
    this._pendingCmds.clear();
    for (const r of this._relays.values()) {
      r.ready = false;
      r.camJoined = false;
      r.mediaId = 0;
      r.mediaPort = 0;
      r.mediaAt = 0;
      r.allocAt = 0;
      r.portAt = 0;
      r.portTries = 0;
    }
    this._stopRlyReq();
    this._portRelayKey = null;
    this._rlyReqRelayKey = null;
    this._activeRelay = null;
    if (wasUp) {
      this._setStatus('searching');
      this.emit('disconnected', why);
      if (!this._lanTimer) this._lanTimer = setInterval(() => { if (!this._sessionUp && !this._closing) this._sendLanSearch(); }, 600);
      if (!this._cloudTimer && !this.lanOnly)
        this._cloudTimer = setInterval(() => { if (!this._sessionUp && !this._closing) this._cloudRound(); }, CLOUD_ROUND_MS);
    }
  }

  _tryDecode(buf) {
    const d = this.xor.decode(buf);
    if (d[0] === 0xf1) return d;
    if (!this.autoKey || !buf.length) return d;
    for (const cand of this._keyCandidates) {
      const x = new Xor1(cand.key);
      const alt = x.decode(buf);
      if (alt[0] === 0xf1) {
        this.log('info', `auto-detected XOR1 key ${cand.key.toString('hex')} (${cand.tag})`);
        this.xor = x;
        this.key = cand.key;
        return alt;
      }
    }
    return d;
  }

  _onPacket(enc, rinfo) {
    let d;
    try { d = this._tryDecode(enc); } catch (e) { return; }
    this._handle(d, rinfo);
  }

  _handle(d, rinfo) {
    if (!d || d.length < 4 || d[0] !== 0xf1) return;
    const type = d[1];
    const len = d.readUInt16BE(2);
    const payload = d.subarray(4, 4 + len);
    this.log('rx', `${rinfo.address}:${rinfo.port}`, `type=0x${type.toString(16)}`, len);

    if (this._isSnPort(rinfo.port) && this._isSnIp(rinfo.address)) {
      this._onSnPacket(type, payload, rinfo);
      return;
    }

    const relay = this._relayFor(rinfo.address, rinfo.port);

    if (relay && rinfo.port === relay.ctrlPort) {
      if (type === MSG.RLY_HELLO_ACK) {
        if (!relay.helloAck) {
          relay.helloAck = true;
          this.log('info', `relay ${rinfo.address} hello ack`);
          this.emit('relay', { relay: rinfo.address, ctrlPort: relay.ctrlPort, stage: 'hello' });
        }
        if (!relay.mediaId && !relay.portAt && !this._portRelayKey) {
          this._portRelayKey = `${rinfo.address}:${relay.ctrlPort}`;
          this._askMediaPort(relay);
        }
        return;
      }
      if (type === MSG.RLY_PORT_ACK && payload.length >= 6) {
        const mediaId = payload.readUInt32BE(0);
        const mediaPort = payload.readUInt16BE(4);
        if (mediaPort && (relay.mediaId !== mediaId || relay.mediaPort !== mediaPort)) {
          relay.mediaId = mediaId;
          relay.mediaPort = mediaPort;
          relay.ready = false;
          relay.mediaAt = 0;
          relay.allocAt = Date.now();
          this._portRelayKey = `${relay.ip}:${relay.ctrlPort}`;
          this.log('info', `relay ${rinfo.address} media port ${mediaPort} (id 0x${(mediaId >>> 0).toString(16)})`);
          this.emit('relay', { relay: rinfo.address, ctrlPort: relay.ctrlPort, stage: 'port', port: mediaPort, id: mediaId });
          this._registerMedia(relay);
          this._startRlyReq(relay);
        }
        return;
      }
      if (type === MSG.RLY_PKT) {
        const rp = parseRlyPkt(payload);
        if (rp && (rp.flags >>> 24) & 0x01) this._relayCamJoined(rinfo.address, relay, rp.id);
        return;
      }
      return;
    }


    if (relay && rinfo.port === relay.mediaPort && relay.mediaId) {
      if (type === MSG.RLY_RDY) {
        this._lastCamRx = Date.now();
        if (payload.length >= 20 && !payload.subarray(0, 20).equals(didBlock(this.did))) {
          this.log('net', 'RLY_RDY for a foreign DID — ignoring');
          return;
        }
        relay.ready = true;
        this._activeRelay = rinfo.address;
        this._viaRelay = { id: relay.mediaId, address: rinfo.address, port: rinfo.port };
        if (!this._sessionUp) {
          this._adoptPath({ address: rinfo.address, port: rinfo.port }, 'relay');
          this._sessionReady('RLY_RDY');
          this.emit('relay', { relay: rinfo.address, ctrlPort: relay.ctrlPort, stage: 'ready' });
        }
        return;
      }
      if (type === MSG.RLY_PKT) {
        const rp = parseRlyPkt(payload);
        if (rp && (rp.flags >>> 24) & 0x01) this._relayCamJoined(rinfo.address, relay, rp.id);
        return;
      }
      if (type === MSG.RLY_STAT) { this._lastCamRx = Date.now(); return; }
      this._onCamPacket(type, payload, rinfo);
      return;
    }

    if (type === MSG.LAN_NOTIFY) return;
    this._onCamPacket(type, payload, rinfo);
  }

  _relayCamJoined(ip, relay, id) {
    this._lastCamRx = Date.now();
    if (!relay.camJoined) {
      relay.camJoined = true;
      this.log('info', `relay ${ip}: CAMERA SIDE ONLINE (id 0x${(id >>> 0).toString(16)})`);
      this.emit('relaycam', { relay: ip, port: relay.mediaPort, id });
    }
  }

  _isSnIp(ip) { return this.serverList.includes(ip); }

  _onSnPacket(type, payload, rinfo) {
    if (type === MSG.HELLO_ACK && payload.length >= 8) {
      const ep = parseEndpoint(payload.subarray(0, 8));
      if (ep && ep.port) {
        this._snStun.set(rinfo.address, ep);
        this.log('info', `me as seen by ${rinfo.address} = ${ep.address}:${ep.port}`);
        this.emit('stun', { sn: rinfo.address, ...ep });
      }
      return;
    }
    if (type === MSG.P2P_REQ_ACK) {
      const st = payload.length >= 4 ? (payload.readUInt32BE(0) >>> 0) : 0xffffffff;
      const prev = this._snStatus.get(rinfo.address);
      if (prev !== st) {
        this._snStatus.set(rinfo.address, st);
        const info = snStatusInfo(st);
        this.log('info', `P2pReqAck ${rinfo.address}: ${info.what}`);
        this.emit('supernode', { sn: rinfo.address, status: st, what: info.what });
      }
      return;
    }
    if (type === MSG.PUNCH_TO) {
      if (payload.length >= 24) {
        try {
          if (payload.subarray(0, 20).equals(didBlock(this.did))) payload = payload.subarray(20);
        } catch (e) { /* no DID prefix */ }
      }
      if (payload.length < 8) return;
      const fam = payload.readUInt16BE(0);
      const port = payload.readUInt16LE(2);
      const ip = `${payload[7]}.${payload[6]}.${payload[5]}.${payload[4]}`;
      if (!port) return;
      if (ip === '0.0.0.0' || fam === 0) {
        this._camRelayPort.set(rinfo.address, port);
        this.log('info', `PunchTo(port-only) from ${rinfo.address}: ${port} (camera relay socket — not punched)`);
        this.emit('punchto', { sn: rinfo.address, family: fam, address: ip, port, portOnly: true });
        return;
      }
      const ep = { address: ip, port };
      this._camEpBySn.set(rinfo.address, ep);
      this.log('info', `PunchTo(camera) via ${rinfo.address}: ${ip}:${port}`);
      this.emit('punchto', { sn: rinfo.address, family: fam, address: ip, port });
      return;
    }
    if (type === MSG.RLY_REQ_ACK) {
      const st = payload.length >= 4 ? (payload.readUInt32BE(0) >>> 0) : 0;
      this.log('net', `RLY_REQ_ACK from ${rinfo.address} (status 0x${st.toString(16)}) — camera is being told`);
      this.emit('snrelay', { sn: rinfo.address, status: st });
      return;
    }
    if (type === MSG.RLY_TO && payload.length >= 20) {
      const ep = parseEndpoint(payload.subarray(0, 16));
      const id = payload.readUInt32BE(16);
      if (!ep || !ep.port || ep.address === '0.0.0.0') return;
      let media = false;
      for (const v of this._relays.values()) {
        if (v.ip !== ep.address) continue;
        if ((v.mediaId && v.mediaId === (id >>> 0)) || (v.mediaPort && v.mediaPort === ep.port)) {
          media = true; break;
        }
      }
      if (media) {
        this._relayMediaAnnounce(ep.address, ep.port, id);
      } else {
        this._relayCtrlAnnounce(ep.address, ep.port, id);
      }
      return;
    }
    if (type === MSG.RLY_LIST) {
      const list = parseRelayList(payload);
      if (list.length) {
        this.log('info', `relay list from ${rinfo.address}: ${list.map((e) => `${e.address}:${e.port}`).join(', ')}`);
        this.emit('relaylist', { list });
        for (const e of list) this._addRelay(e.address, e.port, 0);
      }
      return;
    }
  }

  _onCamPacket(type, payload, rinfo) {
    if (![MSG.PUNCH_PKT, MSG.P2P_RDY, MSG.P2P_RDY_ACK, MSG.DRW, MSG.DRW_ACK,
          MSG.P2P_ALIVE, MSG.P2P_ALIVE_ACK, MSG.CLOSE].includes(type)) return;
    if ((type === MSG.PUNCH_PKT || type === MSG.P2P_RDY || type === MSG.P2P_RDY_ACK) &&
        payload.length >= 20) {
      try {
        if (!payload.subarray(0, 20).equals(didBlock(this.did))) {
          this.log('net', `ignoring foreign DID ${payload.subarray(0, 20).toString('latin1').replace(/\0/g, '')}`);
          return;
        }
      } catch (e) { /* malformed DID — carry on */ }
    }

    const samePath = this._cam && rinfo.address === this._cam.address && rinfo.port === this._cam.port;
    if (!samePath && !this._sessionUp) {
      this._adoptPath({ address: rinfo.address, port: rinfo.port }, 'direct');
    }
    if (!samePath && this._sessionUp) return;

    switch (type) {
      case MSG.PUNCH_PKT:
        this._lastCamRx = Date.now();
        break;
      case MSG.P2P_RDY:
        this._lastCamRx = Date.now();
        this._sendCam(pkt(MSG.P2P_RDY_ACK, didBlock(this.did)));
        this._sessionReady('P2pRdy');
        break;
      case MSG.P2P_RDY_ACK:
        this._lastCamRx = Date.now();
        this._sessionReady('P2pRdyAck');
        break;
      case MSG.P2P_ALIVE:
        this._lastCamRx = Date.now();
        if (!this._viaRelay) this._sendCam(pkt(MSG.P2P_ALIVE_ACK));
        break;
      case MSG.P2P_ALIVE_ACK:
      case MSG.DRW_ACK:
        this._lastCamRx = Date.now();
        if (type === MSG.DRW_ACK) this._onDrwAck(payload);
        break;
      case MSG.DRW:
        this._lastCamRx = Date.now();
        this._onDrw(payload);
        break;
      case MSG.CLOSE:
        this._resetSession('camera closed');
        break;
      default:
        break;
    }
  }

  _adoptPath(ep, kind) {
    this._cam = { ...ep };
    this._viaRelay = kind === 'relay' ? this._viaRelay : null;
    this._setStatus('connecting');
    this.log('info', `camera path established (${kind}): ${ep.address}:${ep.port}`);
    this.emit('path', { ...ep, kind });
    if (kind === 'direct') {
      this._sendCam(pkt(MSG.PUNCH_PKT, didBlock(this.did)));
      this._sendCam(pkt(MSG.PUNCH_PKT, didBlock(this.did)));
      this._sendCam(pkt(MSG.P2P_RDY, didBlock(this.did)));
    }
  }

  _sessionReady(via) {
    if (this._sessionUp) return;
    this._sessionUp = true;
    this._clearSearchTimers();
    this._setStatus('online');
    this.log('info', `session up (${via}${this._viaRelay ? ' via relay ' + this._viaRelay.address : ''}) — logging in and starting stream`);
    this.emit('session');
    this._startSession();
  }

  _clearSearchTimers() {
    if (this._lanTimer) { clearInterval(this._lanTimer); this._lanTimer = null; }
    if (this._cloudTimer) { clearInterval(this._cloudTimer); this._cloudTimer = null; }
  }

  _ack(chan, idx) {
    let set = this._ackPending.get(chan);
    if (!set) { set = new Set(); this._ackPending.set(chan, set); }
    set.add(idx);
  }

  _flushAcks() {
    if (!this._cam) return;
    for (const [chan, set] of this._ackPending) {
      if (!set.size) continue;
      this._sendCam(drwAckFrame(chan, [...set]));
      set.clear();
    }
  }

  _onDrwAck(payload) {
    if (payload.length < 4) return;
    const chan = payload[1];
    const idxs = parseDrwAck(payload);
    this.log('drw', `ack ch${chan} idx=${idxs.join(',')}`);
    if (this._ctrlInFlight && chan === 0 && idxs.includes(this._ctrlInFlight.idx)) {
      clearTimeout(this._ctrlInFlight.timer);
      this._ctrlInFlight = null;
      this._pumpCtrl();
    }
  }

  _onDrw(payload) {
    if (payload.length < 4) return;
    const chan = payload[1];
    const idx = payload.readUInt16BE(2);
    const data = payload.subarray(4);
    this._ack(chan, idx);
    this.log('drw', `ch${chan} idx=${idx} len=${data.length}`);

    if (chan === 1) {
      this._feedVideo(data);
      return;
    }
    if (chan === 2) { this._feedAudio(data); return; }

    let st = this._recv.get(chan);
    if (!st || (chan === 0 && idx === 0)) {
      st = { next: 0, buf: new Map() };
      this._recv.set(chan, st);
    }
    if (idx === st.next || !st.buf.has(idx)) {
      if (st.buf.has(idx)) return;
      st.buf.set(idx, data);
    }
    for (;;) {
      if (st.buf.has(st.next)) {
        const dd = st.buf.get(st.next);
        st.buf.delete(st.next);
        st.next = (st.next + 1) & 0xffff;
        if (chan === 0) this._onCtrl(dd);
        else this.emit(`channel-${chan}`, dd);
      } else if (st.buf.size > 128) {
        st.next = (st.next + 1) & 0xffff;
      } else break;
    }
  }

  _cred() { return { user: this.user, pwd: this.password }; }
  _startSession() {
    this.command({ pro: 'check_user', cmd: 100, devmac: '0000', ...this._cred() }, 8000)
      .then((r) => this.log('info', 'check_user ->', JSON.stringify(r)))
      .catch((e) => this.log('warn', 'check_user failed:', e.message));
    this.command({ pro: 'get_attribute', cmd: 103, ...this._cred() }, 1500).catch(() => {});
    this.command({ pro: 'dev_control', cmd: 102, ...this._cred(), heart: 1 }, 1500).catch(() => {});
    this.startStream().catch(() => {});
    let n = 0;
    const t = setInterval(() => {
      if (this._closing) return clearInterval(t);
      if (++n > 12 || this._latestJpeg) return clearInterval(t);
      this.startStream().catch(() => {});
    }, 700);
  }

  _txCtrlRaw(frame) {
    this._ctrlQueue.push(frame);
    this._pumpCtrl();
  }

  _pumpCtrl() {
    if (this._ctrlInFlight || !this._ctrlQueue.length || !this._sessionUp) return;
    const frame = this._ctrlQueue.shift();
    const idx = this._txIdx++ & 0xffff;
    const fl = { idx, frame, tries: 1 };
    this._ctrlInFlight = fl;
    this._sendCam(drwFrame(0, idx, frame));
    fl.timer = setInterval(() => {
      if (this._ctrlInFlight !== fl) return;
      if (++fl.tries > 5 || !this._sessionUp) {
        clearInterval(fl.timer);
        this._ctrlInFlight = null;
        this._pumpCtrl();
        return;
      }
      this._sendCam(drwFrame(0, idx, frame));
    }, 300);
  }

  command(obj, timeoutMs = 8000) {
    return new Promise((resolve, reject) => {
      const frame = ctrlFrame(obj);
      const id = obj && obj.cmd;
      this.log('tx-ctrl', JSON.stringify(obj));
      if (id === undefined) {
        this._txCtrlRaw(frame);
        resolve(null);
        return;
      }
      const timer = setTimeout(() => {
        this._pendingCmds.delete(id);
        reject(new Error(`timeout waiting for cmd ${id} response`));
      }, timeoutMs);
      this._pendingCmds.set(id, { resolve, reject, timer });
      this._txCtrlRaw(frame);
    });
  }

  _onCtrl(data) {
    this.log('rx-ctrl', data.length, 'bytes');
    for (const msg of extractJsons(data)) {
      this.log('json', JSON.stringify(msg).slice(0, 400));
      this.emit('json', msg);
      if (msg && msg.cmd === undefined) continue;
      for (const [id, p] of [...this._pendingCmds]) {
        if (matchesResponse(id, msg.cmd)) {
          this._pendingCmds.delete(id);
          clearTimeout(p.timer);
          p.resolve(msg);
          break;
        }
      }
    }
  }

  _feedVideo(data) {
    this._videoBuf = this._videoBuf.length ? Buffer.concat([this._videoBuf, data]) : data;
    if (this._videoBuf.length > 8 << 20) this._videoBuf = this._videoBuf.slice(-2);
    for (;;) {
      const m = this._videoBuf.indexOf(AV_MAGIC);
      if (m < 0) { if (this._videoBuf.length > 2) this._videoBuf = this._videoBuf.slice(-2); break; }
      if (m > 0) this._videoBuf = this._videoBuf.slice(m);
      if (this._videoBuf.length < 32) break;
      const h = this._videoBuf;
      const len = h.readUInt32LE(16);
      if (len === 0 || len > 2 * 1024 * 1024) {
        this._videoBuf = this._videoBuf.slice(4);
        continue;
      }
      if (this._videoBuf.length < 32 + len) break;
      const frame = {
        magic: h.subarray(0, 4).toString('hex'),
        codec: h[4],
        type: h[5],
        millis: h.readUInt16LE(6),
        timestamp: h.readUInt32LE(8),
        frameno: h.readUInt32LE(12),
        len,
        data: h.subarray(32, 32 + len),
      };
      this._videoBuf = this._videoBuf.slice(32 + len);
      this._frameCount++;
      this.emit('frame', frame);
      if (frame.codec === CODEC_MJPEG && frame.type === 0 &&
          frame.data.length >= 2 && frame.data[0] === 0xff && frame.data[1] === 0xd8) {
        let jpg = frame.data;
        const eoi = jpg.lastIndexOf(0xd9);
        if (eoi > 2 && jpg[eoi - 1] === 0xff) jpg = jpg.subarray(0, eoi + 1);
        this._latestJpeg = Buffer.from(jpg);
        this._latestJpegAt = Date.now();
        this.emit('jpeg', this._latestJpeg);
      }
    }
  }

  _feedAudio(data) {
    if (data.length < 32 || !data.subarray(0, 4).equals(AV_MAGIC)) return;
    this.emit('audio', {
      codec: data[4], type: data[5],
      timestamp: data.readUInt32LE(8), len: data.readUInt32LE(16),
      data: data.subarray(32),
    });
  }

  get connected() { return this._sessionUp; }
  get latestJpeg() { return this._latestJpeg ? Buffer.from(this._latestJpeg) : null; }
  get frameCount() { return this._frameCount; }

  async startStream(video = 1) {
    return this.command({ pro: 'stream', cmd: 111, video, camsmode: 0, ...this._cred() }, 1000).catch(() => null);
  }

  async snapshot(timeoutMs = 12000) {
    const deadline = Date.now() + timeoutMs;
    const waitJpeg = (ms) => new Promise((resolve) => {
      const left = Math.max(50, deadline - Date.now());
      const t = setTimeout(() => { this.removeListener('jpeg', onJ); resolve(null); }, Math.min(ms, left));
      const onJ = (j) => { clearTimeout(t); this.removeListener('jpeg', onJ); resolve(j); };
      this.once('jpeg', onJ);
    });
    if (this._latestJpeg && Date.now() - this._latestJpegAt < 4000) {
      return Buffer.from(this._latestJpeg);
    }
    if (!this._sessionUp) throw new Error('not connected');

    const fromStream = await waitJpeg(5000);
    if (fromStream) return fromStream;

    await this.startStream(3).catch(() => {});
    const sub = await waitJpeg(5000);
    await this.startStream().catch(() => {});
    if (sub) return sub;

    this.command({ pro: 'snap_shot', cmd: 1001, ...this._cred() }, Math.max(500, deadline - Date.now())).catch(() => {});
    const viaCmd = await waitJpeg(6000);
    if (viaCmd) return viaCmd;
    throw new Error('no snapshot: no JPEG frames received (H.264-only camera? see diagnose)');
  }

  async getParams(timeoutMs = 8000) {
    const direct = await this.command(
      { pro: 'get_parms', cmd: 101, ...this._cred() }, Math.min(timeoutMs, 4000)
    ).catch(() => null);
    if (direct) return direct;
    this.command({ pro: 'dev_control', cmd: 102, ...this._cred(), heart: 1 }, 1000).catch(() => {});
    return new Promise((resolve, reject) => {
      const timer = setTimeout(() => {
        this.removeListener('json', onJson);
        reject(new Error('timeout waiting for get_parms push'));
      }, Math.max(1000, timeoutMs - 4000));
      const onJson = (msg) => {
        if (msg && msg.cmd === 101) {
          clearTimeout(timer);
          this.removeListener('json', onJson);
          resolve(msg);
        }
      };
      this.on('json', onJson);
    });
  }

  async devControl(action, value = 1) {
    return this.command({ pro: 'dev_control', cmd: 102, ...this._cred(), [action]: value }, 8000);
  }

  async ptz(cmd) {
    return this.command({ pro: 'ptz_control', cmd: 120, ...this._cred(), ptzcmd: cmd }, 3000);
  }

  stop() {
    this._closing = true;
    if (this._cam) { try { this._sendCam(pkt(MSG.CLOSE)); } catch (e) { /* ignore */ } }
    for (const t of [this._lanTimer, this._cloudTimer, this._keepAliveTimer,
                     this._watchdogTimer, this._ackTimer, this._mediaTimer]) {
      if (t) clearInterval(t);
    }
    this._stopRlyReq();
    if (this._ctrlInFlight) { clearTimeout(this._ctrlInFlight.timer); this._ctrlInFlight = null; }
    this._lanTimer = this._cloudTimer = this._keepAliveTimer = null;
    this._watchdogTimer = this._ackTimer = this._mediaTimer = null;
    if (this._sock) { try { this._sock.close(); } catch (e) { /* ignore */ } this._sock = null; }
    this._sessionUp = false;
    this._cam = null;
    this._viaRelay = null;
    this._setStatus('idle');
  }
}

Camera365.PTZ = {
  UP: 0, UP_STOP: 1, DOWN: 2, DOWN_STOP: 3,
  LEFT: 4, LEFT_STOP: 5, RIGHT: 6, RIGHT_STOP: 7,
  CENTER: 25, VERTICAL_MIRROR: 1, HORIZONTAL_MIRROR: 2,
};

Camera365.STREAM = {
  H264_MAIN: 0, SUB: 1, MJPEG: 3,
};

module.exports = {
  Camera365,
  Xor1,
  mangleKey,
  didBlock,
  didPrefix,
  pskForDid,
  pkt,
  drwFrame,
  drwAckFrame,
  parseDrwAck,
  ctrlFrame,
  extractJsons,
  p2pReqPayload,
  endpointBuf,
  parseEndpoint,
  parseRelayList,
  rlyPktPayload,
  parseRlyPkt,
  rlyReqPayload,
  matchesResponse,
  snStatusInfo,
  bestLocalIp,
  MSG,
  PSK_BY_PREFIX,
  SERVERS_BY_PSK,
  SN_GROUP_BY_PREFIX,
  RESPONSE_CMD,
  RLY_CAM_ONLINE,
  XOR1_TABLE,
  LAN_PORT,
  SN_PORT,
  SN_PORTS,
  RLY_CTRL_PORT,
  CODEC_MJPEG,
};
