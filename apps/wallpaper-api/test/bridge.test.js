import assert from 'node:assert/strict';
import { createHash } from 'node:crypto';
import { once } from 'node:events';
import http from 'node:http';
import test from 'node:test';
import { createClient } from 'redis';
import { createApiServer } from '../src/app.js';
import {
  createBridgeHandler,
  createBridgeStore,
  keyId,
  privateKey,
  publicKey,
  readBridgeConfig,
  requestCanonical,
  responseCanonical,
  signText,
  validTarget,
  verifyText,
} from '../src/bridge.js';
import { vectors } from './bridge-vectors.js';
const { e622, walltaker } = vectors.keys;
const records = vectors.requests.find((vector) => vector.purpose === 'records');
const NONCE = 'bm9uY2UtdGVzdC0wMDAwMQ';
const sha256 = (data) => createHash('sha256').update(data).digest('hex');
const env = {
  WALLTAKER_BASE_URL: 'https://walltaker.example',
  SECRET_KEY_BASE: 'test-secret',
  BRIDGE_PEER_ID: 'e622',
  BRIDGE_PEER_URL: 'https://e622.example',
  BRIDGE_PEER_KEYS: e622.public_key,
  BRIDGE_SIGNING_KEY: walltaker.seed,
};

async function setup(t, { peerLimit = 0, bridge = true } = {}) {
  const nonces = new Set(),
    limited = [];
  const store = {
    limit: async (...args) => {
      limited.push(args);
      return 60;
    },
  };
  const server = createApiServer({
    store,
    secretKeyBase: 'test-secret',
    baseUrl: env.WALLTAKER_BASE_URL,
    logger: { warn() {}, error() {} },
    repository: {},
    bridgeHandler: bridge
      ? createBridgeHandler({
          config: readBridgeConfig(config),
          logger: { warn() {} },
          now: () => vectors.verify_now,
          bridgeStore: {
            fresh: async (peer, nonce) => !nonces.has(peer + nonce) && !!nonces.add(peer + nonce),
            limit: async () => peerLimit,
          },
        })
      : undefined,
  });
  server.listen(0, '127.0.0.1');
  await once(server, 'listening');
  t.after(
    () =>
      new Promise((resolve) => {
        server.closeAllConnections();
        server.close(resolve);
      }),
  );
  return { base: `http://127.0.0.1:${server.address().port}`, nonces, limited };
}

function signed(
  purpose,
  method,
  target,
  body = '',
  { peer = 'e622', kid = e622.kid, seed = e622.seed, time = vectors.verify_now / 1000, nonce = NONCE } = {},
) {
  const text = requestCanonical({
    purpose,
    method,
    authority: 'walltaker.example',
    target,
    body,
    time,
    peer,
    kid,
    nonce,
  });
  return {
    'bridge-peer': peer,
    'bridge-key': kid,
    'bridge-time': String(time),
    'bridge-nonce': nonce,
    'bridge-purpose': purpose,
    'bridge-signature': signText(text, privateKey(seed)),
  };
}

async function answer(response, purpose, nonce) {
  const body = await response.text(),
    time = response.headers.get('bridge-time');
  assert.equal(response.headers.get('bridge-peer'), 'walltaker');
  assert.equal(response.headers.get('bridge-key'), walltaker.kid);
  assert.ok(
    verifyText(
      responseCanonical({
        purpose,
        status: response.status,
        nonce,
        body,
        time,
        peer: 'walltaker',
        kid: walltaker.kid,
      }),
      response.headers.get('bridge-signature'),
      publicKey(walltaker.public_key),
    ),
  );
  return JSON.parse(body);
}

async function ask(base, purpose, target, { body, ...options } = {}) {
  const response = await fetch(base + target, {
    method: body ? 'POST' : 'GET',
    body,
    headers: signed(purpose, body ? 'POST' : 'GET', target, body, options),
  });
  return [response.status, await answer(response, purpose, options.nonce ?? NONCE), response];
}

test('signatures match the shared examples', () => {
  assert.equal(signText('', privateKey(e622.seed)), vectors.rfc8032_test1_empty_message_signature);
  for (const key of [e622, walltaker]) assert.equal(keyId(key.public_key), key.kid);
  const config = readBridgeConfig(env);
  assert.equal(config.kid, walltaker.kid);
  assert.equal(config.publicKey, walltaker.public_key);
  for (const { origin, authority } of vectors.authority)
    assert.equal(readBridgeConfig({ ...env, WALLTAKER_BASE_URL: origin }).authority, authority);
  for (const target of vectors.targets.valid) assert.equal(validTarget(target), true);
  for (const target of [
    ...vectors.targets.invalid,
    '/_bridge/v1/x/../hello',
    '/_bridge//v1/hello',
    '/_bridge/v1/hello/',
    '/api/../_bridge/v1/hello',
    '/_bridge/v1/card?id=a/b',
    '/_bridge/v1/card?id=a?b',
  ])
    assert.equal(validTarget(target), false, target);
  for (const vector of vectors.requests) {
    assert.equal(sha256(vector.body ?? ''), vector.body_sha256);
    const text = requestCanonical({
      ...vector,
      peer: vector.from,
      kid: vectors.keys[vector.from].kid,
    });
    assert.equal(text, vector.canonical);
    assert.equal(signText(text, privateKey(vectors.keys[vector.from].seed)), vector.headers['bridge-signature']);
  }
  for (const vector of vectors.responses) {
    const text = responseCanonical({
      ...vector,
      nonce: vector.request_nonce,
      peer: vector.from,
      kid: vectors.keys[vector.from].kid,
    });
    assert.equal(text, vector.canonical);
    assert.equal(signText(text, privateKey(vectors.keys[vector.from].seed)), vector.headers['bridge-signature']);
  }
});

test('bridge is off without a signing key and refuses invalid keys', () => {
  assert.equal(readBridgeConfig({ ...env, BRIDGE_SIGNING_KEY: '' }), null);
  assert.throws(() => readBridgeConfig({ ...env, BRIDGE_PEER_KEYS: 'short' }), /Invalid bridge configuration/);
  assert.throws(() => readBridgeConfig({ ...env, BRIDGE_SIGNING_KEY: 'short' }), /Invalid bridge configuration/);
});

test('bridge paths are 404 without a peer', async (t) => {
  const { base, limited } = await setup(t, { bridge: false });
  const response = await fetch(`${base}/_bridge/v1/hello`, { headers: signed('hello', 'GET', '/_bridge/v1/hello') });
  assert.equal(response.status, 404);
  assert.deepEqual(await response.json(), { message: 'Not found.' });
  assert.equal(limited.length, 0);
});

test('hello answers signed, with no record types accepted yet', async (t) => {
  const { base } = await setup(t);
  const [status, hello] = await ask(base, 'hello', '/_bridge/v1/hello');
  assert.equal(status, 200);
  assert.deepEqual(hello, {
    v: 1,
    peer: 'walltaker',
    protocol: [1],
    accepts: [],
    endpoints: ['hello', 'records'],
    keys: [{ kid: walltaker.kid, public_key: walltaker.public_key, not_before: null, not_after: null }],
    stream: null,
    head: 0,
    peer_stream: null,
    cursor: 0,
    time: '2026-12-21T12:00:30.000Z',
  });
});

test('records are applied once and the answer is signed', async (t) => {
  const { base } = await setup(t);
  const post = () =>
    fetch(base + records.target, {
      method: 'POST',
      headers: { ...records.headers, 'content-type': 'application/json' },
      body: records.body,
    });
  const response = await post();
  assert.equal(response.status, 200);
  assert.deepEqual(await answer(response, 'records', records.nonce), {
    v: 1,
    stream: 'c3RyZWFtLWUtNjIyLTAwMQ',
    cursor: 42,
    accepts: [],
    rejected: [{ seq: 42, reason: 'unknown_type', field: null }],
    resync: false,
  });
  const replay = await post();
  assert.equal(replay.status, 401);
  assert.deepEqual(await answer(replay, 'records', records.nonce), { v: 1, error: 'replay' });
});

test('requests with a bad signature are refused', async (t) => {
  const { base, nonces } = await setup(t);
  const body = records.body,
    now = vectors.verify_now / 1000;
  for (const [headers, status, error, target = records.target, sent = body] of [
    [{}, 400, 'bad_request'],
    [signed('records', 'POST', records.target, body, { peer: 'other' }), 401, 'unknown_peer'],
    [signed('records', 'POST', records.target, body, { kid: walltaker.kid, seed: walltaker.seed }), 401, 'unknown_key'],
    [signed('records', 'POST', records.target, body, { time: now - 301 }), 401, 'bad_time'],
    [signed('records', 'POST', records.target, body, { time: now + 301 }), 401, 'bad_time'],
    [signed('hello', 'POST', records.target, body), 400, 'wrong_purpose'],
    [signed('records', 'POST', records.target, body, { seed: walltaker.seed }), 401, 'bad_signature'],
    [records.headers, 401, 'bad_signature', records.target, body.replace('"seq":42', '"seq":43')],
    [records.headers, 401, 'bad_signature', records.target + '?x=1'],
    [records.headers, 413, 'too_large', records.target, 'x'.repeat(1024 * 1024 + 1)],
  ]) {
    const response = await fetch(base + target, { method: 'POST', headers, body: sent });
    assert.equal(response.status, status, error);
    assert.deepEqual(await response.json(), { v: 1, error });
    assert.equal(response.headers.get('bridge-signature'), null);
  }
  assert.equal(nonces.size, 0);
});

test('paths with dot segments are refused', async (t) => {
  const { base } = await setup(t);
  const target = '/_bridge/v1/x/../hello',
    { port } = new URL(base);
  const [response] = await once(
    http.get({ host: '127.0.0.1', port, path: target, headers: signed('hello', 'GET', target) }),
    'response',
  );
  assert.equal(response.statusCode, 400);
  assert.deepEqual(JSON.parse(Buffer.concat(await response.toArray())), { v: 1, error: 'bad_target' });
});

test('invalid batch returns 400', async (t) => {
  const { base } = await setup(t);
  const body = JSON.stringify({
    v: 1,
    stream: 'c3RyZWFtLWUtNjIyLTAwMQ',
    records: [
      { type: 'actor', seq: 4 },
      { type: 'actor', seq: 6 },
    ],
  });
  const answered = await ask(base, 'records', '/_bridge/v1/records', { body });
  assert.deepEqual(answered.slice(0, 2), [400, { v: 1, error: 'bad_request' }]);
});

test('bad headers are refused before reading the body', async (t) => {
  const { base } = await setup(t),
    { port } = new URL(base);
  for (const [headers, status] of [
    [{ ...signed('records', 'POST', records.target, '', { peer: 'other' }), 'content-length': 9 }, 401],
    [{ ...records.headers, 'content-length': 1024 * 1024 + 1 }, 413],
  ]) {
    const request = http.request({ host: '127.0.0.1', port, path: records.target, method: 'POST', headers });
    request.on('error', () => {});
    request.flushHeaders();
    const [response] = await once(request, 'response', { signal: AbortSignal.timeout(2000) });
    assert.equal(response.statusCode, status);
    request.destroy();
  }
});

test('only signed requests count toward the peer limit', async (t) => {
  const peer = await setup(t, { peerLimit: 30 });
  const [status, data, { headers }] = await ask(peer.base, 'hello', '/_bridge/v1/hello');
  assert.deepEqual([status, headers.get('retry-after'), data], [429, '30', { v: 1, error: 'rate_limited' }]);
  const forged = await fetch(`${peer.base}/_bridge/v1/hello`, {
    headers: {
      ...signed('hello', 'GET', '/_bridge/v1/hello', '', { seed: walltaker.seed }),
      'x-forwarded-for': '203.0.113.7',
    },
  });
  assert.deepEqual(
    [forged.status, forged.headers.get('bridge-signature'), peer.limited, peer.nonces.size],
    [401, null, [], 1],
  );
});

function redisTest(name, keys, run) {
  test(name, { skip: !process.env.TEST_REDIS_URL }, async () => {
    const redis = createClient({ url: process.env.TEST_REDIS_URL });
    await redis.connect();
    try {
      await redis.del(keys);
      await run(createBridgeStore(redis), redis);
    } finally {
      await redis.del(keys);
      await redis.close();
    }
  });
}
const now = 1797854430000;
const minute = Math.floor(now / 60000);
redisTest(
  'real Redis keeps each nonce once per peer and counts peer requests',
  ['bridge:v1:nonce:e622:' + NONCE, 'bridge:v1:nonce:other:' + NONCE, 'bridge:v1:rate:e622:' + minute],
  async (store, redis) => {
    assert.equal(await store.fresh('e622', NONCE), true);
    assert.equal(await store.fresh('e622', NONCE), false);
    assert.equal(await store.fresh('other', NONCE), true);
    assert.ok((await redis.ttl('bridge:v1:nonce:e622:' + NONCE)) >= 600);
    for (let i = 0; i < 600; i++) assert.equal(await store.limit('e622', now), 0);
    assert.equal(await store.limit('e622', now), 30);
  },
);
