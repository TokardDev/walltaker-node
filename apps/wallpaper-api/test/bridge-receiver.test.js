import test from 'node:test';
import assert from 'node:assert/strict';
import { spawnSync } from 'node:child_process';
import { bucketHash, bucketOf, createBridgeReceiver, parseRecord } from '../src/bridge-receiver.js';
import { bridgeDatabase } from './bridge-database.js';
import { changed, example, vectors } from './bridge-vectors.js';
import { readRepositoryFile } from './repository-files.js';
const AT = '2026-12-21T12:00:00.000Z';

test('actor and digest parsing', () => {
  for (const { name, input, expected = input } of vectors.records.valid)
    assert.deepEqual(parseRecord(input).record, expected, name);
  for (const { name, like, change, input = changed(example(like), change), reason, field } of vectors.records.invalid) {
    const result = parseRecord(input);
    assert.deepEqual(
      [result.reason, result.field],
      [
        reason,
        field
          ?.split('.')
          .filter((part) => !/^\d+$/.test(part))
          .at(-1) ?? null,
      ],
      name,
    );
  }
  assert.deepEqual(parseRecord({ type: 'actor', id: '1', seq: 3, at: AT }), {
    reason: 'invalid',
    field: 'state',
    id: '1',
  });
  for (const at of ['2026-02-30T00:00:00Z', '0000-01-01T00:00:00Z', '2026-12-21T24:00:00Z']) {
    assert.equal(parseRecord({ type: 'actor', id: '1', seq: 3, at, state: 'deleted' }).field, 'at', at);
  }
  for (const [id, bucket] of Object.entries(vectors.digest.bucket_of)) assert.equal(bucketOf(id), bucket);
  for (const { entries, hash } of vectors.digest.bucket_hash) assert.equal(bucketHash(entries), hash);
  const held = Map.groupBy(vectors.digest.inputs.actor, ({ id }) => bucketOf(id));
  assert.deepEqual(
    Object.fromEntries([...held].map(([key, entries]) => [key, { n: entries.length, h: bucketHash(entries) }])),
    vectors.digest.kinds.actor.buckets,
  );
});

test('the bridge role is not provisioned while the bridge is off', () => {
  const script = readRepositoryFile('scripts', 'provision-bridge.sh');
  const result = spawnSync('/bin/sh', ['-c', script], { env: { PATH: '/nonexistent' }, encoding: 'utf8' });
  assert.deepEqual([result.status, result.stderr], [0, '']);
});

function createPeer() {
  const peer = {
    stream: 'c3RyZWFtLWUtNjIyLTAwMQ',
    log: [],
    actors: new Map(),
    expired: false,
    down: null,
    calls: [],
  };
  peer.add = (fields) => {
    const record = { seq: peer.log.length + 1, at: AT, ...fields };
    peer.log.push(record);
    if (record.type === 'actor') peer.actors.set(record.id, record);
    return record;
  };
  peer.actor = (id, state, name) =>
    peer.add({ type: 'actor', id, state, ...(state === 'live' && { name, card_rev: null }) });
  peer.digest = () => {
    const live = [...peer.actors.values()].filter((r) => r.state === 'live'),
      buckets = {};
    for (const [key, entries] of Map.groupBy(live, (r) => bucketOf(r.id)))
      buckets[key] = { n: entries.length, h: bucketHash(entries) };
    return peer.add({ type: 'digest', kinds: { actor: { count: live.length, buckets } } });
  };
  peer.request = async (purpose, target) => {
    const url = new URL(target, 'https://e622.example'),
      head = peer.log.length;
    peer.calls.push(purpose + url.search);
    if (peer.down) return peer.down;
    if (purpose === 'changes') {
      if (peer.expired) {
        peer.expired = false;
        return { status: 410, data: { v: 1, error: 'cursor_expired', head } };
      }
      const since = Number(url.searchParams.get('since'));
      return { status: 200, data: { v: 1, stream: peer.stream, head, records: peer.log.slice(since, since + 200) } };
    }
    const bucket = url.searchParams.get('bucket'),
      kind = url.searchParams.get('kind');
    const records = [...peer.actors.values()].filter(
      (r) => r.state === 'live' && (!bucket || bucketOf(r.id) === bucket),
    );
    return { status: 200, data: { v: 1, stream: peer.stream, kind, bucket, head, records, next: null } };
  };
  return peer;
}

test('actor records from the peer', { skip: !process.env.TEST_DATABASE_URL }, async (t) => {
  const { admin, role, one } = await bridgeDatabase(t, 'node_bridge_test');

  const pool = await role('provision-bridge.sh');
  const peer = createPeer(),
    warnings = [],
    errors = [];
  let clock = Date.parse(AT);
  const receiver = createBridgeReceiver({
    pool,
    peer: 'e622',
    request: peer.request,
    now: () => clock,
    logger: { warn: (m) => warnings.push(m), error: (m) => errors.push(m) },
  });
  const push = (records) => receiver.receive(peer.stream, records);
  const actor = async (id) =>
    await one("SELECT name,state,seq FROM node_bridge_actors WHERE peer_id='e622' AND foreign_id=$1", [id]);

  await t.test('first push asks for a snapshot', async () => {
    assert.deepEqual(await receiver.position(), { stream: null, cursor: 0 });
    peer.actor('77', 'live', 'Fluffy');
    peer.actor('78', 'live', 'Gone');
    await admin.query(
      "INSERT INTO node_bridge_actors(peer_id,foreign_id,name,state,seq) VALUES ('e622','80','Stale','live',1)",
    );
    assert.deepEqual(await push(peer.log), { stream: peer.stream, cursor: 0, rejected: [], resync: true });
    await receiver.sync();
    assert.deepEqual(peer.calls, ['snapshot?kind=actor&limit=200', 'changes?since=2&limit=200']);
    assert.deepEqual(await receiver.position(), { stream: peer.stream, cursor: 2 });
    assert.deepEqual(await actor('77'), { name: 'Fluffy', state: 'live', seq: '1' });
    assert.deepEqual(await actor('80'), { name: null, state: 'withdrawn', seq: null });
  });
  await t.test('records apply once, in order, and withdrawn removes the name', async () => {
    const renamed = peer.actor('77', 'live', 'Fluffier');
    assert.deepEqual(await push([renamed]), { stream: peer.stream, cursor: 3, rejected: [], resync: false });
    assert.deepEqual(await push([renamed]), { stream: peer.stream, cursor: 3, rejected: [], resync: false });
    assert.equal((await actor('77')).name, 'Fluffier');
    assert.deepEqual(await push([peer.actor('78', 'withdrawn')]), {
      stream: peer.stream,
      cursor: 4,
      rejected: [],
      resync: false,
    });
    assert.deepEqual(await actor('78'), { name: null, state: 'withdrawn', seq: '4' });
  });
  await t.test('unknown and invalid records are skipped', async () => {
    const records = [
      peer.add({ type: 'chat', id: '1', state: 'revoked' }),
      peer.add({ type: 'actor', id: '77', state: 'live', name: 'Two\nlines', card_rev: null }),
    ];
    assert.deepEqual(await push(records), {
      stream: peer.stream,
      cursor: 6,
      resync: false,
      rejected: [
        { seq: 5, reason: 'unknown_type', field: null },
        { seq: 6, reason: 'invalid', field: 'name' },
      ],
    });
    assert.equal(warnings.length, 1);
    assert.deepEqual(await actor('77'), { name: null, state: 'withdrawn', seq: '6' });
    await push([peer.actor('77', 'live', 'Fluffy')]);
    assert.equal((await actor('77')).name, 'Fluffy');
  });
  await t.test('missing records are fetched before going on', async () => {
    peer.actor('79', 'live', 'Newcomer');
    peer.calls.length = 0;
    assert.deepEqual(await push([peer.actor('77', 'deleted')]), {
      stream: peer.stream,
      cursor: 7,
      rejected: [],
      resync: false,
    });
    await receiver.sync();
    assert.deepEqual(peer.calls, ['changes?since=7&limit=200', 'changes?since=9&limit=200']);
    assert.equal((await receiver.position()).cursor, 9);
    assert.deepEqual(await actor('77'), { name: null, state: 'deleted', seq: '9' });
    assert.deepEqual(await actor('79'), { name: 'Newcomer', state: 'live', seq: '8' });
  });
  await t.test('digest mismatch reads the bucket again', async () => {
    peer.calls.length = 0;
    assert.equal((await push([peer.digest()])).cursor, 10);
    await receiver.sync();
    assert.deepEqual(peer.calls, ['changes?since=10&limit=200']);
    peer.calls.length = 0;
    await admin.query("UPDATE node_bridge_actors SET state='live',name='Gone',seq=2 WHERE foreign_id='78'");
    assert.equal((await push([peer.digest()])).cursor, 11);
    await receiver.sync();
    assert.deepEqual(peer.calls, ['snapshot?kind=actor&bucket=34&limit=200', 'changes?since=11&limit=200']);
    assert.deepEqual(await actor('78'), { name: null, state: 'withdrawn', seq: '2' });
    assert.deepEqual((await one('SELECT repair FROM node_bridge_peers')).repair, []);
  });
  await t.test('new stream starts over from a snapshot', async () => {
    Object.assign(peer, { stream: 'bmV3LXN0cmVhbS1lNjIyLT', log: [], actors: new Map(), calls: [] });
    peer.actor('79', 'live', 'Newcomer');
    assert.deepEqual(await push(peer.log), { stream: peer.stream, cursor: 0, rejected: [], resync: true });
    await receiver.sync();
    assert.deepEqual(await receiver.position(), { stream: peer.stream, cursor: 1 });
    assert.deepEqual(await actor('79'), { name: 'Newcomer', state: 'live', seq: '1' });
    assert.deepEqual(await actor('78'), { name: null, state: 'withdrawn', seq: null });
    assert.equal((await actor('77')).state, 'deleted');
  });
  await t.test('snapshot page without next is refused', async () => {
    await admin.query("UPDATE node_bridge_peers SET repair='{actor:34}'");
    peer.down = { status: 200, data: { v: 1, stream: peer.stream, kind: 'actor', bucket: '34', head: 1, records: [] } };
    await receiver.sync();
    assert.deepEqual((await one('SELECT repair FROM node_bridge_peers')).repair, ['actor:34']);
    assert.equal(errors.splice(0).length, 1);
    peer.down = null;
    clock += 60000;
    await receiver.sync();
    assert.deepEqual((await one('SELECT repair FROM node_bridge_peers')).repair, []);
  });
  await t.test('expired cursor takes a full snapshot', async () => {
    peer.actor('81', 'live', 'Later');
    peer.actor('82', 'live', 'Latest');
    Object.assign(peer, { expired: true, calls: [] });
    assert.equal((await push([peer.log.at(-1)])).cursor, 1);
    await receiver.sync();
    assert.deepEqual(peer.calls, [
      'changes?since=1&limit=200',
      'snapshot?kind=actor&limit=200',
      'changes?since=3&limit=200',
    ]);
    assert.deepEqual(await receiver.position(), { stream: peer.stream, cursor: 3 });
    assert.equal((await actor('81')).name, 'Later');
    await admin.query("UPDATE node_bridge_actors SET seq=99 WHERE foreign_id='81'");
    assert.equal((await push([peer.actor('81', 'live', 'Older')])).cursor, 4);
    assert.deepEqual(await actor('81'), { name: 'Later', state: 'live', seq: '99' });
  });
  await t.test('invalid actor stays hidden and does not fail the digest', async () => {
    await admin.query("UPDATE node_bridge_actors SET seq=4 WHERE foreign_id='81'");
    await push([
      peer.add({ type: 'actor', id: '82', state: 'live', name: 'Two\nlines', card_rev: null }),
      peer.digest(),
    ]);
    assert.deepEqual(
      [(await actor('82')).state, (await one('SELECT repair FROM node_bridge_peers')).repair],
      ['withdrawn', []],
    );
  });
  await t.test('failed repair waits for retry-after', async () => {
    await admin.query("UPDATE node_bridge_peers SET repair='{actor:34}'");
    Object.assign(peer, { calls: [], down: { status: 429, data: null, retry: 40 } });
    await receiver.settle();
    assert.deepEqual([peer.calls.length, errors.length], [1, 1]);
    peer.down = null;
    clock += 39000;
    await receiver.settle();
    assert.equal(peer.calls.length, 1);
    clock += 1000;
    await receiver.settle();
    assert.deepEqual(peer.calls.slice(1), ['snapshot?kind=actor&bucket=34&limit=200', 'changes?since=6&limit=200']);
    await receiver.settle();
    assert.equal(peer.calls.length, 3);
  });
  await t.test('the bridge role never deletes', async () => {
    await assert.rejects(pool.query('DELETE FROM node_bridge_actors'), { code: '42501' });
  });
});
