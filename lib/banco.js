// Conexão com o Postgres. A Vercel preenche DATABASE_URL quando o banco é conectado ao projeto.
import pg from 'pg';
let pool, pronto;
function conexao() {
  if (pool) return pool;
  const url = process.env.DATABASE_URL || process.env.POSTGRES_URL;
  if (!url) throw Object.assign(new Error('DATABASE_URL ausente'), { code: 'SEM_BANCO' });
  pool = new pg.Pool({ connectionString: url, max: 3, idleTimeoutMillis: 10000, connectionTimeoutMillis: 10000 });
  pool.on('error', e => console.error('banco', e.message));
  return pool;
}
export const query = (t, p) => conexao().query(t, p);
export async function transacao(f) {
  const c = await conexao().connect();
  try { await c.query('begin'); const r = await f((t, p) => c.query(t, p)); await c.query('commit'); return r; }
  catch (e) { await c.query('rollback').catch(() => {}); throw e; } finally { c.release(); }
}
export function preparar() {
  return pronto ??= transacao(async q => {
    await q('select pg_advisory_xact_lock(731001)');
    await q(`create table if not exists usuarios(id text primary key, usuario text unique not null, nome text not null, hash text not null, papel text not null check(papel in('adm','prof')), prof text unique, criado timestamptz default now())`);
    await q(`create table if not exists sessoes(token text primary key, usuario text not null references usuarios(id) on delete cascade, expira timestamptz not null)`);
    await q(`create table if not exists registros(tipo text, id text, dados jsonb not null, alterado timestamptz default now(), primary key(tipo,id))`);
    await q(`create table if not exists tentativas(chave text not null, quando timestamptz default now())`);
    await q(`create index if not exists tentativas_chave on tentativas(chave,quando)`);
  }).catch(e => { pronto = null; throw e; });
}
