// Único ponto de entrada do servidor. Toda permissão é conferida aqui, nunca só na tela.
import { createHash, randomBytes, scrypt, timingSafeEqual } from 'node:crypto';
import { promisify } from 'node:util';
import { query, transacao, preparar } from '../lib/banco.js';
import { CODIGO_HASH, DADOS } from '../lib/inicial.js';

const scryptA = promisify(scrypt), sha = s => createHash('sha256').update(s).digest('hex');
const DIAS = 30, COOKIE = 'casas_sessao';
class Erro extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const falha = (s, m) => { throw new Erro(s, m); };
const novoId = () => Date.now().toString(36) + randomBytes(4).toString('hex');
const norm = s => String(s ?? '').normalize('NFD').replace(/[\u0300-\u036f]/g, '').toLowerCase().trim();

/* Senhas */
async function cifrar(senha) { const sal = randomBytes(16); return sal.toString('hex') + ':' + (await scryptA(senha, sal, 64)).toString('hex'); }
async function confere(senha, hash) { const [s, h] = hash.split(':'), a = Buffer.from(h, 'hex'), b = await scryptA(senha, Buffer.from(s, 'hex'), 64); return timingSafeEqual(a, b); }
const FALSO = await cifrar(randomBytes(16).toString('hex'));
const senhaOk = s => typeof s === 'string' && s.length >= 8 && s.length <= 200 ? s : falha(400, 'A senha precisa ter pelo menos 8 caracteres.');
const usuarioOk = u => { u = norm(u); return /^[a-z0-9][a-z0-9._@-]{2,59}$/.test(u) ? u : falha(400, 'O usuário precisa ter pelo menos 3 letras ou números, sem espaços.'); };

/* Validação dos campos: só entra no banco o que está nesta lista */
const txt = (n, obrig) => (v, rot) => { v = String(v ?? '').trim().slice(0, n); if (obrig && !v) falha(400, 'Preencha: ' + rot + '.'); return v; };
const data = (v, rot) => /^\d{4}-\d\d-\d\d$/.test(v) && !isNaN(Date.parse(v)) ? v : falha(400, 'Data inválida: ' + rot + '.');
const valor = v => Number.isSafeInteger(v) && v > 0 && v <= 1e13 ? v : falha(400, 'Digite um valor válido.');
const CAMPOS = {
  project: { name: [txt(150, 1), 'nome do projeto'], client: [txt(150)], address: [txt(250)], prof: [txt(60, 1), 'profissional'], status: [txt(60, 1), 'status'], start: [data, 'início'], end: [data, 'previsão de término'], budget: [v => v == null ? null : valor(v)], note: [txt(2000)] },
  prof: { name: [txt(150, 1), 'nome'], role: [txt(100)], reg: [txt(60)], phone: [txt(40)], email: [txt(150)], off: [v => !!v] },
  status: { name: [txt(80, 1), 'nome'], order: [v => Number.isFinite(v) ? v : 99], color: [v => /^#[0-9a-f]{6}$/i.test(v) ? v : '#8a94a3'], final: [v => !!v] },
  item: { name: [txt(150, 1), 'nome'], kind: [v => v === 'Produto' ? 'Produto' : 'Serviço'], off: [v => !!v] },
  exp: { project: [txt(60, 1), 'projeto'], item: [txt(60, 1), 'serviço ou produto'], date: [data, 'data'], value: [valor], note: [txt(500)] },
};
const limpar = (k, d) => Object.fromEntries(Object.entries(CAMPOS[k]).map(([c, [f, r]]) => [c, f(d?.[c], r)]));

const um = async (q, tipo, id) => { const r = await q('select dados from registros where tipo=$1 and id=$2', [tipo, String(id ?? '')]); return r.rows[0]?.dados; };
const existe = async (q, tipo, id, rot) => await um(q, tipo, id) ?? falha(400, rot + ' não encontrado.');
const gravar = (q, tipo, id, d) => q('insert into registros(tipo,id,dados) values($1,$2,$3) on conflict(tipo,id) do update set dados=$3, alterado=now()', [tipo, id, JSON.stringify(d)]);

/* Sessão */
const ler = req => (req.headers.cookie || '').split(/;\s*/).find(c => c.startsWith(COOKIE + '='))?.slice(COOKIE.length + 1);
const cookie = (res, v, seg) => res.setHeader('Set-Cookie', `${COOKIE}=${v}; Path=/; HttpOnly; SameSite=Strict; Max-Age=${seg}${process.env.LOCAL_HTTP ? '' : '; Secure'}`);
async function abrir(res, id) {
  const t = randomBytes(32).toString('hex');
  await query('delete from sessoes where expira<now()');
  await query(`insert into sessoes(token,usuario,expira) values($1,$2,now()+interval '${DIAS} days')`, [sha(t), id]);
  cookie(res, t, DIAS * 86400);
}
async function quem(req) {
  const t = ler(req); if (!t) return null;
  const r = await query('select u.id,u.usuario,u.nome,u.papel,u.prof from sessoes s join usuarios u on u.id=s.usuario where s.token=$1 and s.expira>now()', [sha(t)]);
  return r.rows[0] || null;
}
const ehAdm = u => u.papel === 'adm', soAdm = u => ehAdm(u) || falha(403, 'Só a administração pode fazer isso.');
async function meuProjeto(q, u, id) {
  const p = await um(q, 'project', id);
  if (!p || (!ehAdm(u) && p.prof !== u.prof)) falha(404, 'Projeto não encontrado.');
  return p;
}

const ACOES = {
  async inicio(_, { u }) {
    if (u) return { eu: { papel: u.papel, nome: u.nome, usuario: u.usuario, prof: u.prof, id: u.id } };
    return { eu: null, instalar: !(await query("select 1 from usuarios where papel='adm' limit 1")).rows.length };
  },
  async instalar(d, { res, ip }) {
    await freio('instalar|' + ip);
    if (sha(String(d.codigo ?? '').trim().toUpperCase()) !== CODIGO_HASH) { await errou('instalar|' + ip); falha(403, 'Código de instalação incorreto.'); }
    const nome = txt(150, 1)(d.nome, 'nome'), usuario = usuarioOk(d.usuario), hash = await cifrar(senhaOk(d.senha)), id = novoId();
    await transacao(async q => {
      await q('lock table usuarios in exclusive mode');
      if ((await q("select 1 from usuarios where papel='adm' limit 1")).rows.length) falha(403, 'O administrador já foi criado.');
      await q("insert into usuarios(id,usuario,nome,hash,papel) values($1,$2,$3,$4,'adm')", [id, usuario, nome, hash]);
      for (const [tipo, l] of Object.entries(DADOS)) for (const [i, v] of Object.entries(l)) await gravar(q, tipo, i, v);
    });
    await abrir(res, id); return {};
  },
  async entrar(d, { res, ip }) {
    const usuario = norm(d.usuario).slice(0, 60), ch = ['u|' + usuario + '|' + ip, 'ip|' + ip];
    await freio(ch[0]); await freio(ch[1], 40);
    const x = (await query('select id,hash from usuarios where usuario=$1', [usuario])).rows[0];
    const certo = await confere(String(d.senha ?? '').slice(0, 200), x?.hash || FALSO);
    const bloqueado = x && (await query("select 1 from usuarios u join registros r on r.tipo='prof' and r.id=u.prof where u.id=$1 and (r.dados->>'off')='true'", [x.id])).rows.length;
    if (!x || !certo || bloqueado) { for (const c of ch) await errou(c); falha(401, 'Usuário ou senha incorretos.'); }
    await query('delete from tentativas where chave=$1', [ch[0]]);
    await abrir(res, x.id); return {};
  },
  async sair(_, { req, res }) { const t = ler(req); if (t) await query('delete from sessoes where token=$1', [sha(t)]); cookie(res, '', 0); return {}; },
  async trocar_senha(d, { u, req, ip }) {
    await freio('troca|' + u.id);
    const x = (await query('select hash from usuarios where id=$1', [u.id])).rows[0];
    if (!await confere(String(d.atual ?? '').slice(0, 200), x.hash)) { await errou('troca|' + u.id); falha(400, 'A senha atual está incorreta.'); }
    await query('update usuarios set hash=$2 where id=$1', [u.id, await cifrar(senhaOk(d.nova))]);
    await query('delete from sessoes where usuario=$1 and token<>$2', [u.id, sha(ler(req))]); return {};
  },
  async dados(_, { u }) {
    const D = { project: [], prof: [], status: [], item: [], exp: [], admin: [] };
    const r = ehAdm(u) ? await query('select tipo,id,dados from registros') : await query(
      `select tipo,id,dados from registros where tipo in('status','item') or (tipo='prof' and id=$1) or (tipo='project' and dados->>'prof'=$1)
       or (tipo='exp' and dados->>'project' in (select id from registros where tipo='project' and dados->>'prof'=$1))`, [u.prof]);
    for (const x of r.rows) D[x.tipo]?.push({ ...x.dados, id: x.id });
    if (ehAdm(u)) for (const x of (await query('select id,usuario,nome,papel,prof from usuarios')).rows) {
      if (x.papel === 'adm') D.admin.push({ id: x.id, name: x.nome, login: x.usuario });
      else { const p = D.prof.find(p => p.id === x.prof); if (p) p.login = x.usuario; }
    }
    return D;
  },
  async salvar({ tipo, id, dados }, { u }) {
    if (tipo === 'admin') { soAdm(u); return salvarAdmin(id, dados); }
    if (!Object.hasOwn(CAMPOS, tipo)) falha(400, 'Cadastro desconhecido.');
    if (!['item', 'exp'].includes(tipo)) soAdm(u);
    const v = limpar(tipo, dados), senha = tipo === 'prof' && dados.senha ? await cifrar(senhaOk(dados.senha)) : null;
    const login = tipo === 'prof' && dados.login ? usuarioOk(dados.login) : null, nid = id ? String(id) : novoId();
    await transacao(async q => {
      const antes = id ? await existe(q, tipo, nid, 'Cadastro') : null;
      if (tipo === 'project') {
        if (v.end < v.start) falha(400, 'A previsão de término não pode ser antes do início.');
        await existe(q, 'prof', v.prof, 'Profissional'); await existe(q, 'status', v.status, 'Status');
        Object.assign(v, { progress: antes?.progress ?? 0, log: antes?.log ?? [] });
      } else if (tipo === 'exp') {
        if (antes) { await meuProjeto(q, u, antes.project); v.project = antes.project; }
        await meuProjeto(q, u, v.project); await existe(q, 'item', v.item, 'Serviço ou produto');
        Object.assign(v, { by: antes?.by ?? (ehAdm(u) ? 'adm' : u.prof), at: antes?.at ?? new Date().toISOString() });
      } else {
        if (tipo === 'item' && !ehAdm(u)) v.off = antes?.off ?? false;
        const l = (await q('select id,dados from registros where tipo=$1', [tipo])).rows;
        if (l.some(x => x.id !== nid && norm(x.dados.name) === norm(v.name))) falha(400, 'Já existe um cadastro com esse nome.');
      }
      await gravar(q, tipo, nid, v);
      if (tipo === 'prof') {
        const c = (await q('select id from usuarios where prof=$1', [nid])).rows[0];
        if (!login) { if (senha) falha(400, 'Informe o usuário de acesso junto com a senha.'); if (c) await q('delete from usuarios where id=$1', [c.id]); }
        else {
          await livre(q, login, c?.id);
          if (c) { await q('update usuarios set usuario=$2,nome=$3,hash=coalesce($4,hash) where id=$1', [c.id, login, v.name, senha]); if (senha || v.off) await q('delete from sessoes where usuario=$1', [c.id]); }
          else { if (!senha) falha(400, 'Crie uma senha para esse usuário.'); await q("insert into usuarios(id,usuario,nome,hash,papel,prof) values($1,$2,$3,$4,'prof',$5)", [novoId(), login, v.name, senha, nid]); }
        }
      }
    });
    return { id: nid };
  },
  async excluir({ tipo, id }, { u }) {
    id = String(id ?? '');
    await transacao(async q => {
      if (tipo === 'exp') { const x = await existe(q, 'exp', id, 'Gasto'); await meuProjeto(q, u, x.project); return q("delete from registros where tipo='exp' and id=$1", [id]); }
      soAdm(u);
      if (tipo === 'admin') {
        if (id === u.id) falha(400, 'Você não pode excluir o seu próprio acesso.');
        return q("delete from usuarios where id=$1 and papel='adm'", [id]);
      }
      if (tipo === 'project') await q("delete from registros where tipo='exp' and dados->>'project'=$1", [id]);
      else if (['prof', 'status', 'item'].includes(tipo)) {
        const uso = await q(`select 1 from registros where tipo=$1 and dados->>'${tipo}'=$2 limit 1`, [tipo === 'item' ? 'exp' : 'project', id]);
        if (uso.rows.length) falha(400, 'Este cadastro está em uso e não pode ser excluído.');
        if (tipo === 'prof') await q('delete from usuarios where prof=$1', [id]);
      } else falha(400, 'Cadastro desconhecido.');
      await q('delete from registros where tipo=$1 and id=$2', [tipo, id]);
    });
    return {};
  },
  async andamento(d, { u }) {
    const p = Number.isInteger(d.p) && d.p >= 0 && d.p <= 100 ? d.p : falha(400, 'Andamento inválido.');
    await transacao(async q => {
      await q("select 1 from registros where tipo='project' and id=$1 for update", [String(d.project)]);
      const x = await meuProjeto(q, u, d.project);
      await gravar(q, 'project', String(d.project), { ...x, progress: p, log: [...(x.log || []), { id: novoId(), d: data(d.d, 'data'), p, n: txt(300)(d.n), by: ehAdm(u) ? 'adm' : u.prof }] });
    });
    return {};
  },
  async excluir_andamento(d, { u }) {
    await transacao(async q => {
      await q("select 1 from registros where tipo='project' and id=$1 for update", [String(d.project)]);
      const x = await meuProjeto(q, u, d.project), log = (x.log || []).filter(l => l.id !== d.id);
      await gravar(q, 'project', String(d.project), { ...x, log, progress: log.at(-1)?.p ?? 0 });
    });
    return {};
  },
};
async function livre(q, login, id) { const r = (await q('select id from usuarios where usuario=$1', [login])).rows[0]; if (r && r.id !== id) falha(400, 'Esse nome de usuário já está em uso.'); }
async function salvarAdmin(id, d) {
  const nome = txt(150, 1)(d?.name, 'nome'), login = usuarioOk(d?.login), senha = d?.senha ? await cifrar(senhaOk(d.senha)) : null, nid = id ? String(id) : novoId();
  await transacao(async q => {
    await livre(q, login, nid);
    if (id) { const r = await q("update usuarios set nome=$2,usuario=$3,hash=coalesce($4,hash) where id=$1 and papel='adm'", [nid, nome, login, senha]); if (!r.rowCount) falha(404, 'Administrador não encontrado.'); }
    else { if (!senha) falha(400, 'Crie uma senha para o administrador.'); await q("insert into usuarios(id,usuario,nome,hash,papel) values($1,$2,$3,$4,'adm')", [nid, login, nome, senha]); }
  });
  return { id: nid };
}
// Depois de 6 erros em 15 minutos, bloqueia novas tentativas
async function freio(chave, max = 6) { const r = await query("select count(*)::int n from tentativas where chave=$1 and quando>now()-interval '15 minutes'", [chave]); if (r.rows[0].n >= max) falha(429, 'Muitas tentativas. Aguarde 15 minutos e tente de novo.'); }
async function errou(chave) { await query("delete from tentativas where quando<now()-interval '1 day'"); await query('insert into tentativas(chave) values($1)', [chave]); }

const LIVRES = ['inicio', 'instalar', 'entrar', 'sair'];
export default async function handler(req, res) {
  const fim = (s, o) => { res.statusCode = s; res.setHeader('Content-Type', 'application/json; charset=utf-8'); res.setHeader('Cache-Control', 'no-store'); res.end(JSON.stringify(o)); };
  try {
    if (req.method !== 'POST' || !String(req.headers['content-type']).startsWith('application/json')) return fim(405, { erro: 'Pedido inválido.' });
    const o = req.headers.origin; if (o && new URL(o).host !== (req.headers['x-forwarded-host'] || req.headers.host)) return fim(403, { erro: 'Origem não permitida.' });
    const { acao, ...d } = req.body || {};
    if (!Object.hasOwn(ACOES, acao)) return fim(400, { erro: 'Ação desconhecida.' });
    await preparar();
    const u = await quem(req); if (!u && !LIVRES.includes(acao)) return fim(401, { erro: 'Entre com seu usuário e senha.' });
    const ip = String(req.headers['x-real-ip'] || req.headers['x-forwarded-for'] || req.socket?.remoteAddress || '').split(',')[0].trim();
    fim(200, await ACOES[acao](d, { u, req, res, ip }));
  } catch (e) {
    if (e instanceof Erro) return fim(e.status, { erro: e.message });
    if (e.code === 'SEM_BANCO') return fim(503, { erro: 'O banco de dados ainda não foi conectado. Veja o passo 2 das instruções.' });
    if (e.code === '23505') return fim(400, { erro: 'Esse nome de usuário já está em uso.' });
    console.error(e); fim(500, { erro: 'Não foi possível concluir. Tente de novo em instantes.' });
  }
}
