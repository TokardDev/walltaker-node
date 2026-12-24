import { one, rows } from './activity-common.js';
import { every, sha256, transaction } from './bridge.js';
import {
  check,
  isBatch,
  isId,
  isPlain,
  isRandomId,
  isTime,
  match,
  nullable,
  oneOf,
  pick,
  text,
  whole,
} from './bridge-fields.js';

const OBJECTS = ['actor'];
const ACCEPTS = [...OBJECTS, 'digest'],
  MAX_PAGES = 1000;
const STATES = { actor: ['live', 'withdrawn', 'deleted'] };
const HIDE = { actor: "state='withdrawn',name=NULL,card_rev=NULL" };

// bucketSql must match bucketOf.
export const bucketOf = (id) => sha256(id).slice(0, 2);
export const bucketSql = (column) => `substr(encode(sha256(convert_to(${column}::text,'UTF8')),'hex'),1,2)`;
export const bucketHash = (entries) =>
  sha256(
    [...entries]
      .sort((a, b) => Buffer.compare(Buffer.from(a.id), Buffer.from(b.id)))
      .map(({ id, seq }) => `${id}\n${seq}\n`)
      .join(''),
  );

const isBuckets = (value) => isPlain(value) && Object.keys(value).every(match(/^[0-9a-f]{2}$/));
const readDigest = (kinds) => {
  check(isPlain(kinds), 'kinds');
  return Object.fromEntries(
    OBJECTS.filter((kind) => Object.hasOwn(kinds, kind)).map((kind) => {
      const { count, buckets } = pick(kinds[kind], { count: whole(0), buckets: isBuckets }, kind);
      const read = Object.entries(buckets).map(([key, bucket]) => [
        key,
        pick(bucket, { n: whole(1), h: match(/^[0-9a-f]{64}$/) }, key),
      ]);
      check(read.reduce((sum, [, { n }]) => sum + n, 0) === count, 'count');
      return [kind, { count, buckets: Object.fromEntries(read) }];
    }),
  );
};
const READ = {
  actor: (r) => pick(r, { name: text(64), card_rev: nullable(isId) }),
};

export function parseRecord(r) {
  if (typeof r.type === 'string' && !ACCEPTS.includes(r.type)) return { reason: 'unknown_type', field: null };
  const id = OBJECTS.includes(r.type) && isId(r.id) ? r.id : null;
  try {
    const head = pick(r, { type: oneOf(...ACCEPTS), seq: whole(1), at: isTime });
    if (r.type === 'digest') return { record: { ...head, kinds: readDigest(r.kinds) } };
    const { state } = pick(r, { id: isId, state: oneOf(...STATES[r.type]) });
    return { record: { ...head, id, state, ...(state === 'live' && READ[r.type](r)) } };
  } catch (error) {
    if (!error.field) throw error;
    return { reason: 'invalid', field: error.field, id };
  }
}

export function createBridgeReceiver({ pool, peer, request, now = Date.now, logger = console }) {
  let running = null,
    failures = 0,
    until = 0;
  const write = transaction(pool);
  const place = (c = pool, lock = '') =>
    one(c, `SELECT stream,cursor,repair,kinds FROM node_bridge_peers WHERE peer_id=$1 ${lock}`, [peer]);
  const lockPlace = (c) => place(c, 'FOR UPDATE');
  const onStream = (stream, work) =>
    write(async (c) => ((await lockPlace(c))?.stream === stream ? work(c) : undefined));
  const behind = ({ kinds, repair }) => OBJECTS.find((kind) => !kinds.includes(kind)) ?? repair[0];
  const restart = async (c, stream) => {
    await c.query(
      `INSERT INTO node_bridge_peers(peer_id,stream) VALUES($1,$2)
      ON CONFLICT(peer_id) DO UPDATE SET stream=$2,cursor=NULL,repair='{}',kinds='{}',snapshot_head=NULL,updated_at=CURRENT_TIMESTAMP`,
      [peer, stream],
    );
    for (const kind of OBJECTS) await c.query(`UPDATE node_bridge_${kind}s SET seq=NULL WHERE peer_id=$1`, [peer]);
  };
  const save = {
    actor: async (c, { id, state, seq, invalid = false, name = null, card_rev = null }) => {
      await c.query(
        `INSERT INTO node_bridge_actors(peer_id,foreign_id,state,seq,invalid,name,card_rev) VALUES($1,$2,$3,$4,$5,$6,$7)
        ON CONFLICT(peer_id,foreign_id) DO UPDATE SET state=$3,seq=$4,invalid=$5,name=$6,card_rev=$7,updated_at=CURRENT_TIMESTAMP`,
        [peer, id, state, seq, invalid, name, card_rev],
      );
    },
  };
  const store = async (c, record, snapshot) => {
    const held = await one(
      c,
      `SELECT seq FROM node_bridge_${record.type}s WHERE peer_id=$1 AND foreign_id=$2 FOR UPDATE`,
      [peer, record.id],
    );
    if (held?.seq != null && record.seq < Number(held.seq) + (snapshot ? 0 : 1)) return;
    await save[record.type](c, record);
  };
  const compare = async (c, kinds) => {
    const differ = [];
    for (const kind of OBJECTS.filter((kind) => kinds[kind])) {
      const { buckets } = kinds[kind];
      const held = Map.groupBy(
        await rows(
          c,
          `SELECT foreign_id AS id,seq FROM node_bridge_${kind}s WHERE peer_id=$1 AND (state='live' OR invalid)
        AND seq IS NOT NULL`,
          [peer],
        ),
        ({ id }) => bucketOf(id),
      );
      for (const key of new Set([...held.keys(), ...Object.keys(buckets)])) {
        if (!held.has(key) || bucketHash(held.get(key)) !== buckets[key]?.h) differ.push(`${kind}:${key}`);
      }
    }
    if (differ.length)
      await c.query(
        `UPDATE node_bridge_peers SET repair=ARRAY(SELECT DISTINCT unnest(repair||$2::varchar[]) ORDER BY 1)
      WHERE peer_id=$1`,
        [peer, differ],
      );
  };
  const apply = async (c, raw, snapshot = false) => {
    const { record, reason, field, id } = parseRecord(raw);
    const refuse = async (id, reason, field) => {
      if (id)
        await store(
          c,
          { type: raw.type, id, seq: raw.seq, state: 'withdrawn', invalid: raw.state === 'live' },
          snapshot,
        );
      return { seq: raw.seq, reason, field };
    };
    if (!record) return refuse(id, reason, field);
    if (record.type === 'digest') return compare(c, record.kinds);
    await c.query('SAVEPOINT record');
    try {
      await store(c, record, snapshot);
    } catch (error) {
      if (!error.code?.startsWith('22')) throw error;
      await c.query('ROLLBACK TO SAVEPOINT record');
      return refuse(record.id, 'invalid', null);
    }
  };
  const receive = async (stream, records) => {
    let pull = false;
    const ack = await write(async (c) => {
      const held = await lockPlace(c),
        followed = held?.stream === stream;
      if (!followed) await restart(c, stream);
      if (!followed || held.cursor == null) {
        pull = true;
        return { stream, cursor: 0, rejected: [], resync: true };
      }
      let cursor = Number(held.cursor);
      const rejected = [];
      for (const raw of records) {
        if (raw.seq <= cursor) continue;
        if (raw.seq > cursor + 1) {
          pull = true;
          break;
        }
        const refused = await apply(c, raw);
        if (refused) rejected.push(refused);
        cursor = raw.seq;
      }
      const after = await one(
        c,
        `UPDATE node_bridge_peers SET cursor=$2,updated_at=CURRENT_TIMESTAMP WHERE peer_id=$1
        RETURNING kinds,repair`,
        [peer, cursor],
      );
      if (behind(after)) pull = true;
      return { stream, cursor, rejected, resync: false };
    });
    if (ack.rejected.length)
      logger.warn(`Bridge records refused: ${ack.rejected.map((r) => `${r.seq} ${r.field ?? r.reason}`).join(', ')}`);
    if (pull && now() >= until) sync();
    return ack;
  };
  const isPage = {
    changes: ({ records }) => isBatch(records),
    snapshot: ({ records, next }) =>
      Array.isArray(records) && records.length <= 200 && nullable(match(/^[A-Za-z0-9._~-]{1,128}$/))(next),
  };
  const page = async (purpose, query) => {
    const { status, data, retry } = await request(purpose, `/_bridge/v1/${purpose}?${query}&limit=200`);
    if (status === 410 && purpose === 'changes') return null;
    if (
      status !== 200 ||
      !isPlain(data) ||
      data.v !== 1 ||
      !isRandomId(data.stream) ||
      !whole(0)(data.head) ||
      !isPage[purpose](data)
    ) {
      throw Object.assign(new Error(`${purpose} answered ${status}`), { retry });
    }
    failures = 0;
    return data;
  };
  const snapshot = async (stream, kind, bucket) => {
    const seen = [],
      inScope = (raw) =>
        raw?.type === kind && isId(raw.id) && whole(1)(raw.seq) && (!bucket || bucketOf(raw.id) === bucket);
    let after = null,
      head = null,
      pages = 0;
    do {
      if (++pages > MAX_PAGES) throw new Error('Too many snapshot pages');
      const data = await page(
        'snapshot',
        `kind=${kind}${bucket ? `&bucket=${bucket}` : ''}${after ? `&after=${after}` : ''}`,
      );
      if (data.stream !== stream) return onStream(stream, (c) => restart(c, data.stream));
      head ??= data.head;
      const applied = await onStream(stream, async (c) => {
        for (const raw of data.records.filter(inScope)) {
          seen.push(raw.id);
          await apply(c, raw, true);
        }
        return true;
      });
      if (!applied) return;
      after = data.next;
    } while (after);
    await onStream(stream, (c) => finishSnapshot(c, { kind, bucket, head, seen }));
  };
  // Hide everything missing from the snapshot, unless it's newer.
  const finishSnapshot = async (c, { kind, bucket, head, seen }) => {
    await c.query(
      `UPDATE node_bridge_${kind}s SET ${HIDE[kind]},invalid=false,updated_at=CURRENT_TIMESTAMP
      WHERE peer_id=$1 AND (state='live' OR invalid) AND coalesce(seq,0)<=$2
      AND NOT EXISTS(SELECT 1 FROM unnest($3::text[]) s(id) WHERE s.id=foreign_id)
      AND ($4::text IS NULL OR ${bucketSql('foreign_id')}=$4)`,
      [peer, head, seen, bucket],
    );
    if (bucket)
      return c.query('UPDATE node_bridge_peers SET repair=array_remove(repair,$2::varchar) WHERE peer_id=$1', [
        peer,
        `${kind}:${bucket}`,
      ]);
    await c.query(
      `UPDATE node_bridge_peers SET kinds=array_append(array_remove(kinds,$2::varchar),$2::varchar),
      snapshot_head=CASE WHEN cursor IS NULL THEN LEAST(snapshot_head,$3::bigint) END,updated_at=CURRENT_TIMESTAMP
      WHERE peer_id=$1`,
      [peer, kind, head],
    );
    await c.query(
      `UPDATE node_bridge_peers SET cursor=snapshot_head,snapshot_head=NULL,repair='{}'
      WHERE peer_id=$1 AND cursor IS NULL AND kinds@>$2::varchar[]`,
      [peer, OBJECTS],
    );
  };
  const catchUp = async () => {
    for (let pages = 0; pages < 50; pages++) {
      const held = await place();
      if (!held) return;
      const [kind, bucket = null] = behind(held)?.split(':') ?? [];
      if (kind) {
        await snapshot(held.stream, kind, bucket);
        continue;
      }
      const data = await page('changes', `since=${held.cursor}`);
      if (!data) {
        await pool.query(
          `UPDATE node_bridge_peers SET cursor=NULL,kinds='{}',snapshot_head=NULL
          WHERE peer_id=$1 AND stream=$2`,
          [peer, held.stream],
        );
        continue;
      }
      if (!data.records.length) return;
      const ack = await receive(data.stream, data.records);
      if (!ack.resync && ack.cursor < data.records.at(-1).seq) return;
    }
  };
  const sync = () =>
    (running ||= catchUp()
      .catch((error) => {
        until = now() + 1000 * (error.retry || Math.min(600, 10 * 2 ** failures++));
        logger.error(`Bridge sync with ${peer}: ${error.message}`);
      })
      .finally(() => {
        running = null;
      }));
  const settle = async () => {
    const held = now() >= until && (await place());
    if (held && behind(held)) await sync();
  };
  return {
    accepts: ACCEPTS,
    receive,
    sync,
    async position() {
      const held = await place();
      return { stream: held?.stream ?? null, cursor: Number(held?.cursor ?? 0) };
    },
    settle,
    start: ({ interval = 10000 } = {}) =>
      every(interval, settle, (error) => logger.error(`Bridge sync with ${peer}: ${error.message}`)),
  };
}
