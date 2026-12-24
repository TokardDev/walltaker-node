import pg from 'pg';
import { readdirSync } from 'node:fs';
import { readRepositoryFile } from './repository-files.js';

const directory = process.env.TEST_REPOSITORY_ROOT
  ? process.env.TEST_REPOSITORY_ROOT + 'db/migrations'
  : new URL('../../../db/migrations', import.meta.url);

export const bridgeMigrations = (...names) =>
  readdirSync(directory)
    .filter(
      (file) => file.includes('_add_bridge_') && (!names.length || names.some((name) => file.endsWith(`_${name}.sql`))),
    )
    .sort()
    .map((file) => readRepositoryFile('db/migrations', file))
    .join('\n');

export async function bridgeDatabase(t, name) {
  const bootstrap = new pg.Pool({ connectionString: process.env.TEST_DATABASE_URL }),
    url = new URL(process.env.TEST_DATABASE_URL),
    pools = [];
  await bootstrap.query(`CREATE DATABASE ${name}`);
  await bootstrap.end();
  url.pathname = '/' + name;
  const open = (max) => {
      const pool = new pg.Pool({ connectionString: url.href, max });
      pools.push(pool);
      return pool;
    },
    admin = open(2);
  t.after(() => Promise.all(pools.map((pool) => pool.end())));
  const rows = async (sql, values) => (await admin.query(sql, values)).rows;
  await admin.query(bridgeMigrations());
  return {
    admin,
    rows,
    one: async (sql, values) => (await rows(sql, values))[0],
    // Uses the grants from the provision script.
    async role(script) {
      url.username = `${name}_${pools.length}`;
      url.password = 'test';
      await admin.query(`CREATE ROLE ${url.username} LOGIN PASSWORD 'test'`);
      for (const line of readRepositoryFile('scripts', script).split('\n')) {
        const grant = /^SELECT format\('(GRANT [^']+)', :'[a-z_]+'\) \\gexec$/.exec(line)?.[1];
        if (grant) await admin.query(grant.replace('%I', url.username));
      }
      return open(2);
    },
  };
}
