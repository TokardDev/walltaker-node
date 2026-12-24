import { createHash, createPrivateKey, createPublicKey, randomBytes, sign, verify } from 'node:crypto';
import { isBatch, isPeer, isRandomId, match } from './bridge-fields.js';
import { RATE } from './redis.js';

const SKEW = 300,
  MAX_BODY = 1024 * 1024,
  PEER_PER_MINUTE = 600;
const HEADERS = ['bridge-peer', 'bridge-key', 'bridge-time', 'bridge-nonce', 'bridge-purpose', 'bridge-signature'];
const PKCS8 = Buffer.from('302e020100300506032b657004220420', 'hex');
const isKey = match(/^[A-Za-z0-9_-]{43}$/),
  isKeyId = match(/^[A-Za-z0-9_-]{16}$/);
const isSeconds = match(/^[1-9][0-9]{0,11}$/),
  isSignature = match(/^[A-Za-z0-9_-]{86}$/);
const inTime = (seconds, now) => Math.abs(now - seconds * 1000) <= SKEW * 1000;

export const sha256 = (data) => createHash('sha256').update(data).digest('hex');
export const randomId = () => randomBytes(16).toString('base64url');
export const transaction = (pool) => async (work) => {
  const c = await pool.connect();
  try {
    await c.query('BEGIN');
    const result = await work(c);
    await c.query('COMMIT');
    return result;
  } catch (error) {
    await c.query('ROLLBACK').catch(() => {});
    throw error;
  } finally {
    c.release();
  }
};
export const every = (interval, work, failed) => {
  let running = null;
  const timer = setInterval(() => {
    running ||= work()
      .catch(failed)
      .finally(() => {
        running = null;
      });
  }, interval);
  timer.unref();
  return async () => {
    clearInterval(timer);
    await running;
  };
};
export const wireOk = (data) => ({ status: 200, data: { v: 1, ...data } });
export const wireError = (status, error, more) => ({ status, data: { v: 1, error, ...more } });

export const keyId = (x) => createHash('sha256').update(Buffer.from(x, 'base64url')).digest('base64url').slice(0, 16);
export const privateKey = (seed) =>
  createPrivateKey({ key: Buffer.concat([PKCS8, Buffer.from(seed, 'base64url')]), format: 'der', type: 'pkcs8' });
export const publicKey = (x) => createPublicKey({ key: { kty: 'OKP', crv: 'Ed25519', x }, format: 'jwk' });
export const signText = (text, key) => sign(null, Buffer.from(text), key).toString('base64url');
export const verifyText = (text, signature, key) =>
  verify(null, Buffer.from(text), key, Buffer.from(signature, 'base64url'));
// The raw path is signed, refuse anything a proxy could rewrite.
export const validTarget = (target) =>
  target.length <= 2048 && /^\/_bridge\/v1\/[a-z]+(?:\?[A-Za-z0-9\-._~=&,]*)?$/.test(target);
export const requestCanonical = ({ purpose, method, authority, target, body, time, peer, kid, nonce }) =>
  ['BRIDGE-V1-REQUEST', purpose, method, authority, target, sha256(body ?? ''), time, peer, kid, nonce].join('\n');
export const responseCanonical = ({ purpose, status, nonce, body, time, peer, kid }) =>
  ['BRIDGE-V1-RESPONSE', purpose, status, nonce, sha256(body), time, peer, kid].join('\n');

export function readBridgeConfig(env) {
  if (!env.BRIDGE_SIGNING_KEY) return null;
  const keys = (env.BRIDGE_PEER_KEYS || '')
    .split(',')
    .map((value) => value.trim())
    .filter(Boolean);
  const url = new URL(env.BRIDGE_PEER_URL || 'invalid:');
  if (
    !isPeer(env.BRIDGE_PEER_ID) ||
    !isKey(env.BRIDGE_SIGNING_KEY) ||
    !keys.length ||
    !keys.every(isKey) ||
    !['http:', 'https:'].includes(url.protocol)
  )
    throw new Error('Invalid bridge configuration');
  const key = privateKey(env.BRIDGE_SIGNING_KEY),
    x = createPublicKey(key).export({ format: 'jwk' }).x;
  return {
    id: 'walltaker',
    authority: new URL(env.WALLTAKER_BASE_URL).host,
    key,
    kid: keyId(x),
    publicKey: x,
    peer: {
      id: env.BRIDGE_PEER_ID,
      url: url.origin,
      keys: new Map(keys.map((value) => [keyId(value), publicKey(value)])),
    },
  };
}

export function createBridgeStore(redis) {
  const limit = async (scope, max, now) => {
    const count = Number(
      await redis.eval(RATE, { keys: [`bridge:v1:rate:${scope}:${Math.floor(now / 60000)}`], arguments: ['60000'] }),
    );
    return count > max ? 60 - (Math.floor(now / 1000) % 60) : 0;
  };
  return {
    async fresh(peer, nonce) {
      return (await redis.set(`bridge:v1:nonce:${peer}:${nonce}`, '1', { NX: true, EX: 2 * SKEW + 1 })) === 'OK';
    },
    limit: (peer, now) => limit(peer, PEER_PER_MINUTE, now),
  };
}

async function read(source) {
  const chunks = [];
  let size = 0;
  for await (const chunk of source) {
    if ((size += chunk.length) > MAX_BODY) return null;
    chunks.push(chunk);
  }
  return Buffer.concat(chunks);
}

function parseRecords(body) {
  let data;
  try {
    data = JSON.parse(body);
  } catch {
    return null;
  }
  return data?.v === 1 && isRandomId(data.stream) && isBatch(data.records) && data.records.length ? data : null;
}

export function createBridgeClient({ config, fetchImpl = fetch, now = Date.now }) {
  const { id, kid, peer } = config,
    authority = new URL(peer.url).host;
  return async (purpose, target, body) => {
    const time = Math.floor(now() / 1000),
      nonce = randomId(),
      method = body == null ? 'GET' : 'POST';
    const text = requestCanonical({ purpose, method, authority, target, body, time, peer: id, kid, nonce });
    const response = await fetchImpl(peer.url + target, {
      method,
      body,
      redirect: 'error',
      signal: AbortSignal.timeout(10000),
      headers: {
        ...(body != null && { 'content-type': 'application/json' }),
        'bridge-peer': id,
        'bridge-key': kid,
        'bridge-time': String(time),
        'bridge-nonce': nonce,
        'bridge-purpose': purpose,
        'bridge-signature': signText(text, config.key),
      },
    });
    const retryAfter = Math.ceil(response.headers.get('retry-after')) || 0;
    // A 429 can come from a proxy without a signature.
    if (response.status === 429) {
      await response.body?.cancel();
      return { status: 429, data: null, retry: Math.min(300, Math.max(1, retryAfter || 30)) };
    }
    const answer = await read(response.body ?? []);
    if (!answer) throw new Error(`${purpose} answered too much`);
    const { status } = response;
    const [from, theirKid, at, , , signature] = HEADERS.map((name) => response.headers.get(name) || '');
    const key = from === peer.id && peer.keys.get(theirKid);
    const signed = responseCanonical({ purpose, status, nonce, body: answer, time: at, peer: from, kid: theirKid });
    if (!key || !isSeconds(at) || !inTime(at, now()) || !isSignature(signature) || !verifyText(signed, signature, key))
      throw new Error(`${purpose} answered without a valid signature`);
    return { status, data: JSON.parse(answer), retry: Math.min(3600, retryAfter) };
  };
}

export function createBridgeHandler({ config, bridgeStore, receiver, now = Date.now }) {
  const { authority, peer } = config;
  const endpoints = {
    'GET hello': async () => {
      const theirs = await receiver.position();
      return wireOk({
        peer: config.id,
        protocol: [1],
        accepts: receiver.accepts,
        endpoints: Object.keys(endpoints).map((key) => key.split(' ')[1]),
        keys: [{ kid: config.kid, public_key: config.publicKey, not_before: null, not_after: null }],
        stream: null,
        head: 0,
        peer_stream: theirs.stream,
        cursor: theirs.cursor,
        time: new Date(now()).toISOString(),
      });
    },
    'POST records': async (body) => {
      const batch = parseRecords(body);
      if (!batch) return wireError(400, 'bad_request');
      const { stream, cursor, rejected, resync } = await receiver.receive(batch.stream, batch.records);
      return wireOk({ stream, cursor, accepts: receiver.accepts, rejected, resync });
    },
  };
  return async (request, response, url) => {
    const purpose = /^\/_bridge\/v1\/([a-z]+)$/.exec(url.pathname)?.[1],
      endpoint = endpoints[`${request.method} ${purpose}`];
    const reply = ({ status, data, retry }, nonce) => {
      const body = JSON.stringify(data),
        time = Math.floor(now() / 1000);
      if (retry) response.setHeader('retry-after', retry);
      response.writeHead(status, {
        'content-type': 'application/json',
        'cache-control': 'no-store',
        ...(nonce && {
          'bridge-peer': config.id,
          'bridge-key': config.kid,
          'bridge-time': String(time),
          'bridge-signature': signText(
            responseCanonical({ purpose, status, nonce, body, time, peer: config.id, kid: config.kid }),
            config.key,
          ),
        }),
      });
      response.end(body);
    };
    const fail = (status, error, nonce) => reply(wireError(status, error), nonce);
    if (!endpoint) return fail(404, 'not_found');
    const [from, kid, time, nonce, claimed, signature] = HEADERS.map((name) => request.headers[name] || '');
    if (!isPeer(from) || !isKeyId(kid) || !isSeconds(time) || !isRandomId(nonce) || !isSignature(signature))
      return fail(400, 'bad_request');
    if (!validTarget(request.url)) return fail(400, 'bad_target');
    if (from !== peer.id) return fail(401, 'unknown_peer');
    const key = peer.keys.get(kid);
    if (!key) return fail(401, 'unknown_key');
    if (!inTime(time, now())) return fail(401, 'bad_time');
    if (claimed !== purpose) return fail(400, 'wrong_purpose');
    if (Number(request.headers['content-length']) > MAX_BODY) return fail(413, 'too_large');
    const body = await read(request.iterator({ destroyOnReturn: false }));
    if (!body) {
      request.resume();
      return fail(413, 'too_large');
    }
    const { method, url: target } = request;
    const text = requestCanonical({ purpose, method, authority, target, body, time, peer: from, kid, nonce });
    if (!verifyText(text, signature, key)) return fail(401, 'bad_signature');
    if (!(await bridgeStore.fresh(from, nonce))) return fail(401, 'replay', nonce);
    // After the signature, or anyone could use up the peer's limit.
    const retry = await bridgeStore.limit(from, now());
    return reply(retry ? { ...wireError(429, 'rate_limited'), retry } : await endpoint(body, url.searchParams), nonce);
  };
}
