// Conexão com o Postgres. A Vercel preenche DATABASE_URL quando o banco é conectado ao projeto.
import pg from 'pg';
let pool, pronto;
function conexao() {
  if (pool) return pool;
  // Aceita também a linha inteira copiada do painel (DATABASE_URL="...")
  const url = (process.env.DATABASE_URL || process.env.POSTGRES_URL || '').trim().replace(/^DATABASE_URL\s*=\s*/, '').replace(/^["']|["']$/g, '');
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
    await q(`create table if not exists usuarios(id text primary key, usuario text unique not null, nome text not null, hash text not null, papel text not null constraint usuarios_papel_check check(papel in('super','adm','prof')), prof text unique, criado timestamptz default now())`);
    await q(`create table if not exists sessoes(token text primary key, usuario text not null references usuarios(id) on delete cascade, expira timestamptz not null)`);
    await q(`create table if not exists registros(tipo text, id text, dados jsonb not null, alterado timestamptz default now(), primary key(tipo,id))`);
    await q(`create table if not exists tentativas(chave text not null, quando timestamptz default now())`);
    // Unidades: o que existia antes delas fica na unidade 'principal'
    await q(`create table if not exists unidades(id text primary key, dados jsonb not null, criado timestamptz default now())`);
    await q(`alter table registros add column if not exists unidade text not null default 'principal'`);
    await q(`alter table usuarios add column if not exists unidade text`);
    await q(`create index if not exists registros_unidade on registros(unidade,tipo)`);
    await q(`create table if not exists historico(id bigserial primary key, quando timestamptz default now(), unidade text, usuario text not null, acao text not null, detalhe text not null)`);
    if (!(await q(`select 1 from pg_constraint where conname='usuarios_papel_check' and pg_get_constraintdef(oid) like '%super%'`)).rows.length) {
      await q(`alter table usuarios drop constraint if exists usuarios_papel_check`);
      await q(`alter table usuarios add constraint usuarios_papel_check check(papel in('super','adm','prof'))`);
    }
    await q(`insert into unidades(id,dados) select 'principal','{"name":"Unidade principal","city":"","manager":"","phone":"","off":false}' where not exists(select 1 from unidades)`);
    // O administrador mais antigo vira o superusuário
    await q(`update usuarios set papel='super', unidade=null where id=(select id from usuarios where papel='adm' order by criado limit 1) and not exists(select 1 from usuarios where papel='super')`);
    await q(`update usuarios set unidade='principal' where papel<>'super' and unidade is null`);
    await q(`create index if not exists tentativas_chave on tentativas(chave,quando)`);
  }).catch(e => { pronto = null; throw e; });
}
