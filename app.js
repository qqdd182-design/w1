#!/usr/bin/env node
/** app server: prepares runtime core, writes config from env, spawns it on the panel port. Env: PORT, ID, WSPATH, CORE_URL, LOGLEVEL. */
'use strict';

const fs = require('fs');
const path = require('path');
const https = require('https');
const http = require('http');
const zlib = require('zlib');
const { spawn } = require('child_process');

const PORT = Number(process.env.SERVER_PORT || process.env.PORT || 8080);
const UUID = process.env.ID || process.env.UUID || '4db04a79-e336-485d-8f3b-27766c19e794';
const RAW_PATH = process.env.WSPATH || process.env.WS_PATH || '/ws-5afb907a';
const WS_PATH = RAW_PATH.startsWith('/') ? RAW_PATH : `/${RAW_PATH}`;

const HERE = __dirname;
const CORE_BIN = path.join(HERE, 'core');
const CONFIG_PATH = path.join(require('os').tmpdir(), 'cfg.json');
const ZIP_PATH = path.join(require('os').tmpdir(), 'dl.zip');

const CORE_URL =
  process.env.CORE_URL ||
  (process.arch === 'arm64'
    ? 'https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-arm64-v8a.zip'
    : 'https://github.com/XTLS/Xray-core/releases/download/v26.11.9/Xray-linux-64.zip');

function die(msg) {
  console.error(`[app] FATAL: ${msg}`);
  process.exit(1);
}

const NETWORK = (process.env.NETWORK || 'ws').toLowerCase();
const REALITY_PRIVATE = process.env.REALITY_PRIVATE || '8IQ0Pc1c3jZQv1OmRrIHralSFQQxuTH4nL2cbCocKH8';
const REALITY_SHORTID = process.env.REALITY_SHORTID || 'fc5fef38';
const REALITY_DEST = process.env.REALITY_DEST || 'www.microsoft.com:443';
const REALITY_SNI = process.env.REALITY_SNI || 'www.microsoft.com';

function buildStreamSettings() {
  if (NETWORK === 'reality') {
    return {
      network: 'tcp',
      security: 'reality',
      realitySettings: {
        show: false,
        dest: REALITY_DEST,
        xver: 0,
        serverNames: [REALITY_SNI],
        privateKey: REALITY_PRIVATE,
        shortIds: [REALITY_SHORTID],
      },
    };
  }
  if (NETWORK === 'xhttp') {
    return {
      network: 'xhttp',
      security: 'none',
      xhttpSettings: { path: WS_PATH, mode: 'packet-up' },
    };
  }
  return {
    network: 'ws',
    security: 'none',
    wsSettings: { path: WS_PATH },
  };
}

function buildConfig() {
  const client = NETWORK === 'reality'
    ? { id: UUID, email: 'app', flow: 'xtls-rprx-vision' }
    : { id: UUID, email: 'app' };
  return {
    log: { loglevel: process.env.LOGLEVEL || 'warning' },
    inbounds: [
      {
        listen: '0.0.0.0',
        port: PORT,
        protocol: 'vless',
        settings: {
          clients: [client],
          decryption: 'none',
        },
        streamSettings: buildStreamSettings(),
        sniffing: {
          enabled: true,
          destOverride: ['http', 'tls', 'quic'],
        },
      },
    ],
    outbounds: [
      { protocol: 'freedom', tag: 'direct' },
      { protocol: 'blackhole', tag: 'block' },
    ],
  };
}

function fetchToFile(url, dest, redirectsLeft) {
  const left = redirectsLeft == null ? 5 : redirectsLeft;
  return new Promise((resolve, reject) => {
    const mod = url.startsWith('https') ? https : http;
    const req = mod.get(
      url,
      {
        timeout: 120000,
        headers: { 'User-Agent': 'web-api/1.0' },
      },
      (res) => {
        if (res.statusCode >= 300 && res.statusCode < 400 && res.headers.location) {
          res.resume();
          if (left <= 0) return reject(new Error('too many redirects'));
          return fetchToFile(res.headers.location, dest, left - 1).then(resolve, reject);
        }
        if (res.statusCode !== 200) {
          reject(new Error(`download HTTP ${res.statusCode} for ${url}`));
          res.resume();
          return;
        }
        const out = fs.createWriteStream(dest);
        res.pipe(out);
        out.on('finish', () => out.close(resolve));
        out.on('error', reject);
      }
    );
    req.on('error', reject);
    req.on('timeout', () => req.destroy(new Error('download timeout')));
  });
}

/** Minimal ZIP reader: inflate the largest binary entry. */
function extractCoreFromZip(zipBuf, destPath) {
  const sig = Buffer.from([0x50, 0x4b, 0x03, 0x04]); // PK\x03\x04
  let offset = 0;
  while (offset + 30 <= zipBuf.length) {
    const i = zipBuf.indexOf(sig, offset);
    if (i < 0) break;
    const compression = zipBuf.readUInt16LE(i + 8);
    const compSize = zipBuf.readUInt32LE(i + 18);
    const uncompSize = zipBuf.readUInt32LE(i + 22);
    const nameLen = zipBuf.readUInt16LE(i + 26);
    const extraLen = zipBuf.readUInt16LE(i + 28);
    const nameStart = i + 30;
    const nameEnd = nameStart + nameLen;
    if (nameEnd + extraLen + compSize > zipBuf.length) {
      offset = i + 4;
      continue;
    }
    const name = zipBuf.slice(nameStart, nameEnd).toString('utf8');
    const dataStart = nameEnd + extraLen;
    const dataEnd = dataStart + compSize;
    const base = name.split('/').pop();
    if (uncompSize > 1000000 && !base.includes('.')) {
      const compressed = zipBuf.slice(dataStart, dataEnd);
      let raw;
      if (compression === 0) {
        raw = compressed;
      } else if (compression === 8) {
        raw = zlib.inflateRawSync(compressed);
      } else {
        throw new Error(`unsupported ZIP compression ${compression} for ${name}`);
      }
      if (uncompSize && raw.length !== uncompSize) {
        // allow mismatch only if uncompSize was 0 (zip64 / unset); otherwise warn
        if (uncompSize > 0 && Math.abs(raw.length - uncompSize) > 0) {
          console.warn(
            `[app] size note: inflated=${raw.length} header=${uncompSize} for ${name}`
          );
        }
      }
      fs.writeFileSync(destPath, raw);
      fs.chmodSync(destPath, 0o755);
      return raw.length;
    }
    offset = dataEnd;
  }
  throw new Error('core entry not found in zip');
}

async function downloadWithRetry(url, dest, attempts) {
  let last;
  for (let n = 1; n <= attempts; n++) {
    try {
      console.log(`downloading core, attempt ${n}`);
      await fetchToFile(url, dest);
      return;
    } catch (e) {
      last = e;
      console.error(`[app] download failed attempt ${n}: ${e.message}`);
      try {
        fs.unlinkSync(dest);
      } catch (_) {}
    }
  }
  throw last || new Error('download failed');
}

async function ensureCore() {
  if (fs.existsSync(CORE_BIN)) {
    try {
      fs.chmodSync(CORE_BIN, 0o755);
    } catch (_) {}
    const st = fs.statSync(CORE_BIN);
    if (st.size > 1_000_000) {
      console.log(`[app] reusing cached core, bytes: ${st.size}`);
      return;
    }
  }

  await downloadWithRetry(CORE_URL, ZIP_PATH, 3);
  const zipBuf = fs.readFileSync(ZIP_PATH);
  const bytes = extractCoreFromZip(zipBuf, CORE_BIN);
  console.log(`core extracted, bytes: ${bytes}`);
  try {
    fs.unlinkSync(ZIP_PATH);
  } catch (_) {}
}

function fetchJson(url) {
  return new Promise((resolve) => {
    const req = https.get(url, { timeout: 15000, headers: { 'User-Agent': 'web-api/1.0' } }, (res) => {
      let data = '';
      res.on('data', (c) => { data += c; });
      res.on('end', () => {
        try { resolve(JSON.parse(data)); } catch (_) { resolve(null); }
      });
    });
    req.on('error', () => resolve(null));
    req.on('timeout', () => { req.destroy(); resolve(null); });
  });
}

/** Log outbound IP/ASN once at startup so the panel console shows the exit verdict. */
async function probeOutbound() {
  const info = await fetchJson('https://ipinfo.io/json');
  if (info && info.ip) {
    console.log(`[probe] ip=${info.ip} org=${info.org || ''} city=${info.city || ''} region=${info.region || ''} country=${info.country || ''} hostname=${info.hostname || ''}`);
  } else {
    const alt = await fetchJson('https://ip-api.com/json/?fields=status,query,as,isp,org,city,regionName,country,hosting,proxy');
    if (alt && alt.query) {
      console.log(`[probe] ip=${alt.query} as=${alt.as || ''} isp=${alt.isp || ''} org=${alt.org || ''} city=${alt.city || ''} country=${alt.country || ''} hosting=${alt.hosting} proxy=${alt.proxy}`);
    } else {
      console.log('[probe] outbound lookup failed (network may still be fine; dial test decides)');
    }
  }
  console.log(`[probe] listen port=${PORT} network=${NETWORK} arch=${process.arch} node=${process.version}`);
}

async function main() {
  if (!UUID || UUID === 'CHANGE_ME') {
    console.warn('[app] WARNING: UUID is still CHANGE_ME — set env UUID before real use');
  }
  if (!Number.isFinite(PORT) || PORT <= 0) {
    die(`invalid PORT/SERVER_PORT: ${process.env.SERVER_PORT || process.env.PORT}`);
  }

  fs.writeFileSync(CONFIG_PATH, JSON.stringify(buildConfig(), null, 2));
  console.log(`starting core on port ${PORT} network=${NETWORK} path=${WS_PATH}`);

  await probeOutbound();
  await ensureCore();

  const child = spawn(CORE_BIN, ['run', '-c', CONFIG_PATH], {
    stdio: 'inherit',
    env: process.env,
  });

  child.on('exit', (code, signal) => {
    console.error(`[app] core exited code=${code} signal=${signal}`);
    process.exit(code || 1);
  });

  process.on('SIGTERM', () => child.kill('SIGTERM'));
  process.on('SIGINT', () => child.kill('SIGINT'));
}

main().catch((err) => die(err.stack || err.message));
