import test from 'node:test';
import assert from 'node:assert/strict';
import pg from 'pg';
import bcrypt from 'bcryptjs';
import { randomBytes } from 'node:crypto';
import { mkdtemp, cp, writeFile, rm, unlink, readFile } from 'node:fs/promises';
import { tmpdir } from 'node:os';
import { setTimeout } from 'node:timers/promises';
import { join } from 'node:path';
import { fileURLToPath } from 'node:url';
import { migrate, validateBaseline } from '../migrate.js';
const schemaDirectory = process.env.NODE_SCHEMA_DIR || fileURLToPath(new URL('../../../db/', import.meta.url));
test(
  'Node schema setup handles fresh/existing data, locks, SQL migrations, rollback and checksums',
  { skip: !process.env.TEST_DATABASE_URL },
  async () => {
    const boot = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 1 }),
      name = 'node_schema_' + randomBytes(5).toString('hex');
    let pool, directory;
    try {
      await boot.query('CREATE DATABASE ' + name);
      const url = new URL(process.env.TEST_DATABASE_URL);
      url.pathname = '/' + name;
      pool = new pg.Pool({ connectionString: url.href, max: 2 });
      directory = await mkdtemp(join(tmpdir(), 'node-schema-'));
      await cp(schemaDirectory, directory, { recursive: true });
      const options = { directory, logger: { log() {} } };
      await migrate(pool, options);
      await migrate(pool, { ...options, check: true });
      assert.equal(
        (await pool.query("SELECT 'requires_api_key'::ability AS ability")).rows[0].ability,
        'requires_api_key',
      );
      assert.equal(
        (await pool.query("SELECT to_regclass('index_node_link_events_on_link_id_and_id') AS name")).rows[0].name,
        'index_node_link_events_on_link_id_and_id',
      );
      assert.equal((await pool.query("SELECT to_regclass('node_browse_boosts') AS name")).rows[0].name,'node_browse_boosts');
    assert.equal((await pool.query("SELECT to_regclass('index_past_links_on_link_id_created_at_id') AS name")).rows[0].name,'index_past_links_on_link_id_created_at_id');
    assert.equal((await pool.query('SELECT count(*) FROM node_browse_boosts')).rows[0].count,'0');
    assert.equal((await pool.query('SELECT reaction_expires_at,last_active_at FROM node_browse_boosts')).rows.length,0);
    assert.equal((await pool.query('SELECT count(*) FROM node_browse_reactions')).rows[0].count,'0');
    assert.equal((await pool.query('SELECT count(*) FROM node_e621_tags')).rows[0].count, '0');
    assert.equal((await pool.query('SELECT fingerprint FROM node_e621_tag_catalog WHERE id=true')).rows[0].fingerprint, null);
    assert.ok((await pool.query("SELECT similarity('native','native') AS score")).rows[0].score > 0.9);
      assert.equal((await pool.query('SELECT count(*) FROM users')).rows[0].count, '8');
      assert.equal((await pool.query('SELECT count(*) FROM wallpaper_clients')).rows[0].count, '19');
      // Rebaseline an existing installation without erasing its SQL migration
      // history: later migrations must never be reapplied to the same schema.
      await pool.query("UPDATE users SET details='preserve account content' WHERE username='evil'");
      await pool.query("DELETE FROM node_schema_migrations WHERE version='00000000000000'");
      await migrate(pool, options);
      assert.equal(
        (await pool.query("SELECT details FROM users WHERE username='evil'")).rows[0].details,
        'preserve account content',
      );
      await writeFile(
        join(directory, 'migrations', '00000000000001_probe.sql'),
        'CREATE TABLE migration_probe(id bigint);',
      );
      await assert.rejects(migrate(pool, { ...options, check: true }), /Pending migration/);
      await Promise.all([migrate(pool, options), migrate(pool, options)]);
      assert.equal(
        (await pool.query("SELECT count(*) FROM node_schema_migrations WHERE version='00000000000001'")).rows[0].count,
        '1',
      );
      await writeFile(
        join(directory, 'migrations', '00000000000002_failure.sql'),
        'CREATE TABLE partial_migration(id bigint); SELECT 1/0;',
      );
      await assert.rejects(migrate(pool, options), { code: '22012' });
      assert.equal((await pool.query("SELECT to_regclass('public.partial_migration') AS name")).rows[0].name, null);
      await unlink(join(directory, 'migrations', '00000000000002_failure.sql'));
      await writeFile(join(directory, 'migrations', '00000000000001_probe.sql'), 'SELECT 1;');
      await assert.rejects(migrate(pool, options), /checksum changed/);
      await pool.query("UPDATE node_schema_migrations SET checksum='tampered' WHERE version='00000000000000'");
      await assert.rejects(migrate(pool, options), /baseline checksum/);
    } finally {
      await pool?.end();
      for (let attempt = 0; attempt < 20; attempt++) {
        try {
          await boot.query('DROP DATABASE IF EXISTS ' + name);
          break;
        } catch (error) {
          if (error.code !== '55006' || attempt === 19) throw error;
          await setTimeout(25);
        }
      }
      await boot.end();
      if (directory) await rm(directory, { recursive: true, force: true });
    }
  },
);

const options = { directory: schemaDirectory, logger: { log() {} } };
async function withLegacyDatabase(run) {
  const boot = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL, max: 1 });
  const name = 'legacy_schema_' + randomBytes(5).toString('hex');
  let pool;
  try {
    await boot.query('CREATE DATABASE ' + name);
    const url = new URL(process.env.TEST_DATABASE_URL);
    url.pathname = '/' + name;
    pool = new pg.Pool({ connectionString: url.href, max: 2 });
    await pool.query(await readFile(new URL('./fixtures/rails-schema.sql', import.meta.url), 'utf8'));
    await pool.query(await readFile(new URL('./fixtures/rails-records.sql', import.meta.url), 'utf8'));
    // Reproduce the metadata left by the failed production baseline attempt.
    await pool.query(
      'CREATE TABLE node_schema_migrations(version text PRIMARY KEY,checksum text NOT NULL,applied_at timestamptz NOT NULL DEFAULT now())',
    );
    await run(pool);
  } finally {
    await pool?.end();
    await boot.query('DROP DATABASE IF EXISTS ' + name);
    await boot.end();
  }
}
async function applicationSnapshot(pool) {
  const { rows: tables } = await pool.query(
    "SELECT c.relname,c.oid FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace WHERE n.nspname='public' AND c.relkind='r' AND c.relname NOT LIKE 'node_%' ORDER BY c.relname",
  );
  const records = [];
  for (const { relname, oid } of tables) {
    records.push({
      table: relname,
      oid,
      rows: (await pool.query(`SELECT row_to_json(t)::text AS record FROM public."${relname}" t ORDER BY 1`)).rows,
    });
  }
  return records;
}
async function schemaSnapshot(pool) {
  const { rows } = await pool.query(`SELECT c.relname,c.relkind,a.attname,a.attnotnull,a.atttypid,a.atttypmod,
    pg_get_expr(d.adbin,d.adrelid) AS definition FROM pg_class c JOIN pg_namespace n ON n.oid=c.relnamespace
    LEFT JOIN pg_attribute a ON a.attrelid=c.oid AND a.attnum>0 AND NOT a.attisdropped
    LEFT JOIN pg_attrdef d ON d.adrelid=c.oid AND d.adnum=a.attnum
    WHERE n.nspname='public' ORDER BY c.relname,a.attnum`);
  const constraints = (
    await pool.query(
      "SELECT conrelid::regclass::text AS table_name,conname,pg_get_constraintdef(oid) AS definition,convalidated FROM pg_constraint WHERE connamespace='public'::regnamespace ORDER BY 1,2",
    )
  ).rows;
  const indexes = (
    await pool.query("SELECT indexname,indexdef FROM pg_indexes WHERE schemaname='public' ORDER BY indexname")
  ).rows;
  const sequences = [];
  for (const { relname, relkind } of rows)
    if (relkind === 'S')
      sequences.push({ name: relname, rows: (await pool.query(`SELECT * FROM public."${relname}"`)).rows });
  return { rows, constraints, indexes, sequences };
}
async function assertNoUpgrade(pool, before, data) {
  assert.deepEqual(await schemaSnapshot(pool), before);
  assert.deepEqual(await applicationSnapshot(pool), data);
  assert.equal((await pool.query('SELECT count(*) FROM node_schema_migrations')).rows[0].count, '0');
  assert.equal(
    (await pool.query("SELECT count(*) FROM pg_namespace WHERE nspname LIKE 'node_upgrade_reference_%'")).rows[0].count,
    '0',
  );
}

test(
  'genuine populated Rails databases upgrade automatically and preserve all application records',
  { skip: !process.env.TEST_DATABASE_URL },
  async (t) => {
    for (const version of ['20261018000000', '20261018163000'])
      await t.test(version, () =>
        withLegacyDatabase(async (pool) => {
          if (version === '20261018163000')
            await pool.query('INSERT INTO schema_migrations(version) VALUES($1)', [version]);
          const data = await applicationSnapshot(pool),
            before = await schemaSnapshot(pool);
          await assert.rejects(migrate(pool, { ...options, check: true }), /baseline is pending/);
          await assertNoUpgrade(pool, before, data);
          // No application tables or Node tables came from the Node baseline.
          assert.equal(
            (await pool.query("SELECT count(*) FROM pg_tables WHERE schemaname='public' AND tablename LIKE 'node_%'"))
              .rows[0].count,
            '1',
          );
          await Promise.all([migrate(pool, options), migrate(pool, options)]);
          assert.deepEqual(await applicationSnapshot(pool), data);
          await validateBaseline(pool, schemaDirectory);
          await migrate(pool, { ...options, check: true });
          assert.equal((await pool.query('SELECT count(*) FROM node_schema_migrations')).rows[0].count, '9');
          assert.equal(
            (await pool.query("SELECT 'requires_api_key'::ability AS ability")).rows[0].ability,
            'requires_api_key',
          );
          assert.equal((await pool.query('SELECT count(*) FROM node_newsroom_states')).rows[0].count, '1');
          assert.equal((await pool.query('SELECT count(*) FROM node_bot_settings')).rows[0].count, '4');
          assert.equal((await pool.query("SELECT walltaker_api_authenticate('oldkey01') AS id")).rows[0].id, '1');
          assert.ok(
            await bcrypt.compare(
              'legacy-password',
              (await pool.query('SELECT password_digest FROM users WHERE id=1')).rows[0].password_digest,
            ),
          );
          assert.equal(
            (await pool.query("SELECT to_regclass('public.index_pending_node_wallpaper_events') AS name")).rows[0].name,
            'index_pending_node_wallpaper_events',
          );
          await pool.query(
            "INSERT INTO node_automation_jobs(job_key,kind,created_at,updated_at) VALUES('new-job','bot-link',now(),now())",
          );
          await assert.rejects(pool.query("UPDATE node_automation_jobs SET status='invalid'"), { code: '23514' });
          const after = await schemaSnapshot(pool);
          await migrate(pool, options);
          assert.deepEqual(await schemaSnapshot(pool), after);
        }),
      );
  },
);

test(
  'partial legacy upgrade repairs missing columns, sequences, indexes, constraints and functions',
  { skip: !process.env.TEST_DATABASE_URL },
  () =>
    withLegacyDatabase(async (pool) => {
      await pool.query(`CREATE TABLE node_automation_events(id bigserial PRIMARY KEY,request_key varchar(160) NOT NULL,
    generation bigint NOT NULL,created_at timestamp(6) NOT NULL,updated_at timestamp(6) NOT NULL);
    INSERT INTO node_automation_events(request_key,generation,created_at,updated_at) VALUES('keep-event',42,'2026-10-01','2026-10-02');
    DROP INDEX index_comments_on_user_id;
    ALTER TABLE comments DROP CONSTRAINT fk_rails_03de2dc08c;
    ALTER TABLE users ALTER COLUMN system_account DROP NOT NULL;
    ALTER TABLE users DROP COLUMN username_changed_at;
    DROP SEQUENCE users_id_seq CASCADE;`);
      const data = await applicationSnapshot(pool);
      await migrate(pool, options);
      // The missing nullable column is restored as NULL, leaving every old value intact.
      const restored = data.find((t) => t.table === 'users');
      restored.rows = restored.rows.map((r) => ({
        record: JSON.stringify({ ...JSON.parse(r.record), username_changed_at: null }),
      }));
      // row_to_json preserves column order; compare parsed values for this case.
      const values = (s) => s.map((t) => ({ ...t, rows: t.rows.map((r) => JSON.parse(r.record)) }));
      assert.deepEqual(values(await applicationSnapshot(pool)), values(data));
      assert.deepEqual(
        (await pool.query('SELECT request_key,generation,effects,delivery_attempts FROM node_automation_events')).rows,
        [{ request_key: 'keep-event', generation: '42', effects: {}, delivery_attempts: 0 }],
      );
      assert.equal(
        (
          await pool.query(
            "INSERT INTO users(username,created_at,updated_at) VALUES('next-user',now(),now()) RETURNING id",
          )
        ).rows[0].id,
        '3',
      );
      assert.equal(
        (
          await pool.query(
            "INSERT INTO node_automation_events(request_key,generation,created_at,updated_at) VALUES('next-event',43,now(),now()) RETURNING id",
          )
        ).rows[0].id,
        '2',
      );
      assert.ok((await pool.query("SELECT to_regclass('index_comments_on_user_id') AS name")).rows[0].name);
      await assert.rejects(
        pool.query('INSERT INTO comments(user_id,link_id,created_at,updated_at) VALUES(9999,1,now(),now())'),
        { code: '23503' },
      );
    }),
);

test(
  'legacy databases without a prior Node migration attempt upgrade normally',
  { skip: !process.env.TEST_DATABASE_URL },
  () =>
    withLegacyDatabase(async (pool) => {
      await pool.query('DROP TABLE node_schema_migrations');
      const data = await applicationSnapshot(pool);
      await migrate(pool, options);
      assert.deepEqual(await applicationSnapshot(pool), data);
      await migrate(pool, { ...options, check: true });
    }),
);

test(
  're-adopting an upgraded Rails database preserves later Node history and records',
  { skip: !process.env.TEST_DATABASE_URL },
  () =>
    withLegacyDatabase(async (pool) => {
      await migrate(pool, options);
      await pool.query("UPDATE node_bot_settings SET enabled=false,revision=7 WHERE name='ki'");
      await pool.query(
        "INSERT INTO node_automation_jobs(job_key,kind,created_at,updated_at) VALUES('keep-job','bot-link',now(),now())",
      );
      const history = (
        await pool.query("SELECT * FROM node_schema_migrations WHERE version<>'00000000000000' ORDER BY version")
      ).rows;
      const jobs = (await pool.query('SELECT * FROM node_automation_jobs')).rows;
      const data = await applicationSnapshot(pool);
      await pool.query("DELETE FROM node_schema_migrations WHERE version='00000000000000'");
      await migrate(pool, options);
      assert.deepEqual(
        (await pool.query("SELECT * FROM node_schema_migrations WHERE version<>'00000000000000' ORDER BY version"))
          .rows,
        history,
      );
      assert.deepEqual((await pool.query('SELECT * FROM node_automation_jobs')).rows, jobs);
      assert.deepEqual((await pool.query("SELECT enabled,revision FROM node_bot_settings WHERE name='ki'")).rows, [
        { enabled: false, revision: '7' },
      ]);
      assert.deepEqual(await applicationSnapshot(pool), data);
    }),
);

test(
  'legacy checksum/history preflight rejects tampering before changing application schema',
  { skip: !process.env.TEST_DATABASE_URL },
  async (t) => {
    for (const entry of [
      { version: '00000000000000', error: /Applied baseline checksum changed/ },
      { version: '20261025231500', error: /Applied migration checksum changed/ },
      { version: '20990101000000', error: /applied migration is missing/ },
    ])
      await t.test(entry.version, () =>
        withLegacyDatabase(async (pool) => {
          await pool.query("INSERT INTO node_schema_migrations(version,checksum) VALUES($1,'tampered')", [
            entry.version,
          ]);
          const before = await schemaSnapshot(pool),
            data = await applicationSnapshot(pool);
          await assert.rejects(migrate(pool, options), entry.error);
          assert.deepEqual(await schemaSnapshot(pool), before);
          assert.deepEqual(await applicationSnapshot(pool), data);
          assert.deepEqual((await pool.query('SELECT version,checksum FROM node_schema_migrations')).rows, [
            { version: entry.version, checksum: 'tampered' },
          ]);
        }),
      );
  },
);

test(
  'incompatible legacy schemas fail with actionable errors and roll back all upgrade changes',
  { skip: !process.env.TEST_DATABASE_URL },
  async (t) => {
    const cases = [
      {
        name: 'incompatible enum order',
        sql: "ALTER TYPE ability RENAME VALUE 'can_show_videos' TO 'unexpected_ability'",
        error: /ability.*enum labels differ/,
      },
      {
        name: 'unsupported Rails version',
        sql: "INSERT INTO schema_migrations(version) VALUES('20270101000000')",
        error: /unsupported latest version 20270101000000/,
      },
      { name: 'missing Rails history', sql: 'DROP TABLE schema_migrations', error: /no Rails migration history/ },
      {
        name: 'incompatible column type',
        sql: 'ALTER TABLE users ALTER COLUMN details TYPE text',
        error: /users.details.*expected character varying, found text/,
      },
      {
        name: 'conflicting index',
        sql: 'CREATE INDEX index_node_automation_events_on_request_key ON comments(content)',
        error: /index_node_automation_events_on_request_key.*definition differs/,
      },
      {
        name: 'conflicting constraint',
        sql: 'ALTER TABLE comments DROP CONSTRAINT fk_rails_03de2dc08c; ALTER TABLE comments ADD CONSTRAINT fk_rails_03de2dc08c FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE',
        error: /comments.fk_rails_03de2dc08c.*constraint definition differs/,
      },
      {
        name: 'duplicate data blocks unique index and sequence restart rolls back',
        sql: "DROP INDEX unique_usernames; UPDATE users SET username='same-name'; ALTER SEQUENCE users_id_seq RESTART WITH 1",
        error: /could not create unique index "unique_usernames"/,
      },
      {
        name: 'orphaned data blocks foreign key',
        sql: 'ALTER TABLE comments DROP CONSTRAINT fk_rails_03de2dc08c; UPDATE comments SET user_id=99999',
        error: /comments.*fk_rails_03de2dc08c/,
      },
      {
        name: 'missing identifiers cannot be invented',
        sql: "CREATE TABLE node_automation_events(request_key varchar(160) NOT NULL); INSERT INTO node_automation_events VALUES('existing')",
        error: /node_automation_events.id.*identifiers.*cannot be reconstructed/,
      },
      {
        name: 'missing required populated column',
        sql: "CREATE TABLE node_automation_events(id bigint,request_key varchar(160),generation bigint,created_at timestamp(6)); INSERT INTO node_automation_events VALUES(1,'existing',1,now())",
        error: /node_automation_events.updated_at.*no safe default/,
      },
    ];
    for (const entry of cases)
      await t.test(entry.name, () =>
        withLegacyDatabase(async (pool) => {
          await pool.query(entry.sql);
          const before = await schemaSnapshot(pool),
            data = await applicationSnapshot(pool);
          await assert.rejects(migrate(pool, options), entry.error);
          await assertNoUpgrade(pool, before, data);
        }),
      );
    await t.test('baseline validation failure rolls back the upgrade', () =>
      withLegacyDatabase(async (pool) => {
        const directory = await mkdtemp(join(tmpdir(), 'legacy-baseline-'));
        try {
          await cp(schemaDirectory, directory, { recursive: true });
          const expected = JSON.parse(await readFile(join(directory, 'baseline.json'), 'utf8'));
          expected.push({ table: 'users', column: 'deliberately_missing', type: 'text', nullable: 'YES' });
          await writeFile(join(directory, 'baseline.json'), JSON.stringify(expected));
          const before = await schemaSnapshot(pool),
            data = await applicationSnapshot(pool);
          await assert.rejects(
            migrate(pool, { ...options, directory }),
            /Baseline schema mismatch: users.deliberately_missing/,
          );
          await assertNoUpgrade(pool, before, data);
        } finally {
          await rm(directory, { recursive: true, force: true });
        }
      }),
    );
  },
);
