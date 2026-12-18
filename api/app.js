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
let falso; const FALSO = () => falso ??= cifrar(randomBytes(16).toString('hex'));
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
  unit: { name: [txt(150, 1), 'nome da unidade'], city: [txt(150)], manager: [txt(150)], phone: [txt(40)], off: [v => !!v] },
  item: { name: [txt(150, 1), 'nome'], kind: [v => v === 'Produto' ? 'Produto' : 'Serviço'], off: [v => !!v] },
  exp: { project: [txt(60, 1), 'projeto'], item: [txt(60, 1), 'serviço ou produto'], date: [data, 'data'], value: [valor], note: [txt(500)] },
};
const limpar = (k, d) => Object.fromEntries(Object.entries(CAMPOS[k]).map(([c, [f, r]]) => [c, f(d?.[c], r)]));

// Toda leitura e gravação passa pela unidade (uni): uma unidade nunca enxerga a outra
const um = async (q, uni, tipo, id) => { const r = await q('select dados from registros where unidade=$1 and tipo=$2 and id=$3', [uni, tipo, String(id ?? '')]); return r.rows[0]?.dados; };
const existe = async (q, uni, tipo, id, rot) => await um(q, uni, tipo, id) ?? falha(400, rot + ' não encontrado.');
const gravar = async (q, uni, tipo, id, d) => {
  const r = await q('insert into registros(unidade,tipo,id,dados) values($1,$2,$3,$4) on conflict(tipo,id) do update set dados=$4, alterado=now() where registros.unidade=$1', [uni, tipo, id, JSON.stringify(d)]);
  if (!r.rowCount) falha(404, 'Cadastro não encontrado.');
};
const anotar = (q, u, uni, acao, detalhe) => q('insert into historico(unidade,usuario,acao,detalhe) values($1,$2,$3,$4)', [uni, u.nome, acao, String(detalhe).slice(0, 400)]);
const reais = c => 'R$ ' + (c / 100).toLocaleString('pt-BR', { minimumFractionDigits: 2 });
const ROT = { project: 'projeto', prof: 'profissional', status: 'status', item: 'serviço ou produto', exp: 'gasto' };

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
  const r = await query(`select u.id,u.usuario,u.nome,u.papel,u.prof,u.unidade from sessoes s join usuarios u on u.id=s.usuario left join unidades n on n.id=u.unidade where s.token=$1 and s.expira>now() and (u.papel='super' or (n.dados->>'off')='false')`, [sha(t)]);
  return r.rows[0] || null;
}
const ehSuper = u => u.papel === 'super', soSuper = u => ehSuper(u) || falha(403, 'Só o superusuário pode fazer isso.');
const ehAdm = u => u.papel === 'adm' || ehSuper(u), soAdm = u => ehAdm(u) || falha(403, 'Só a administração pode fazer isso.');
async function meuProjeto(q, u, uni, id) {
  const p = await um(q, uni, 'project', id);
  if (!p || (!ehAdm(u) && p.prof !== u.prof)) falha(404, 'Projeto não encontrado.');
  return p;
}

const ACOES = {
  async inicio(_, { u }) {
    if (u) return { eu: { papel: u.papel, nome: u.nome, usuario: u.usuario, prof: u.prof, id: u.id, unidade: u.unidade && (await query('select dados from unidades where id=$1', [u.unidade])).rows[0]?.dados.name } };
    return { eu: null, instalar: !(await query("select 1 from usuarios where papel='super' limit 1")).rows.length };
  },
  async instalar(d, { res, ip }) {
    await freio('instalar|' + ip);
    if (sha(String(d.codigo ?? '').trim().toUpperCase()) !== CODIGO_HASH) { await errou('instalar|' + ip); falha(403, 'Código de instalação incorreto.'); }
    const nome = txt(150, 1)(d.nome, 'nome'), usuario = usuarioOk(d.usuario), hash = await cifrar(senhaOk(d.senha)), id = novoId();
    await transacao(async q => {
      await q('lock table usuarios in exclusive mode');
      if ((await q("select 1 from usuarios where papel='super' limit 1")).rows.length) falha(403, 'O administrador já foi criado.');
      await q("insert into usuarios(id,usuario,nome,hash,papel) values($1,$2,$3,$4,'super')", [id, usuario, nome, hash]);
      // Só preenche os status se a unidade ainda não tiver nenhum (ao recriar o acesso, nada muda)
      const vazia = !(await q("select 1 from registros where unidade='principal' and tipo='status' limit 1")).rows.length;
      if (vazia && (await q("select 1 from unidades where id='principal'")).rows.length) for (const [i, v] of Object.entries(DADOS.status)) await gravar(q, 'principal', 'status', i, v);
    });
    await abrir(res, id); return {};
  },
  async entrar(d, { res, ip }) {
    const usuario = norm(d.usuario).slice(0, 60), ch = ['u|' + usuario + '|' + ip, 'ip|' + ip];
    await freio(ch[0]); await freio(ch[1], 40);
    const x = (await query('select id,hash from usuarios where usuario=$1', [usuario])).rows[0];
    const certo = await confere(String(d.senha ?? '').slice(0, 200), x?.hash || await FALSO());
    const bloqueado = x && (await query("select 1 from usuarios u left join registros r on r.tipo='prof' and r.id=u.prof left join unidades n on n.id=u.unidade where u.id=$1 and ((r.dados->>'off')='true' or (n.dados->>'off')='true')", [x.id])).rows.length;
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
  // Sem "desde", devolve tudo; com "desde", só o que mudou depois daquele número
  async dados({ desde }, { u, uni }) {
    const rev = Number((await query('select v from versoes where unidade=$1', [uni])).rows[0]?.v ?? 0);
    const parcial = Number.isSafeInteger(desde) && desde >= 0 && desde <= rev, min = parcial ? desde : -1;
    if (parcial && desde === rev) return { rev, igual: true };
    const D = { rev, project: [], prof: [], status: [], item: [], exp: [] };
    const r = ehAdm(u) ? await query('select tipo,id,dados from registros where unidade=$1 and rev>$2', [uni, min]) : await query(
      `select tipo,id,dados from registros where unidade=$2 and rev>$3 and (tipo in('status','item') or (tipo='prof' and id=$1) or (tipo='project' and dados->>'prof'=$1)
       or (tipo='exp' and dados->>'project' in (select id from registros where unidade=$2 and tipo='project' and dados->>'prof'=$1)))`, [u.prof, uni, min]);
    for (const x of r.rows) D[x.tipo]?.push({ ...x.dados, id: x.id });
    if (ehAdm(u) && D.prof.length) for (const x of (await query("select usuario,prof from usuarios where unidade=$1 and papel='prof'", [uni])).rows) { const p = D.prof.find(p => p.id === x.prof); if (p) p.login = x.usuario; }
    if (parcial) {
      D.parcial = true;
      D.fora = (await query('select tipo,id from excluidos where unidade=$1 and rev>$2', [uni, min])).rows.map(x => x.tipo + '/' + x.id);
      // O profissional confere a lista dos próprios projetos: algum pode ter passado para outra pessoa
      if (!ehAdm(u)) D.meus = (await query("select id from registros where unidade=$1 and tipo='project' and dados->>'prof'=$2", [uni, u.prof])).rows.map(x => x.id);
    }
    return D;
  },
  // Visão do superusuário: todas as unidades, acessos e histórico
  async painel(d, { u }) {
    soSuper(u); const hoje = data(d.hoje, 'data');
    const rev = hoje + '/' + ((await query('select max(id) m from historico')).rows[0].m ?? 0);
    if (d.desde === rev) return { rev, igual: true };
    const unit = (await query(`select n.id, n.dados,
      (select count(*)::int from registros r where r.unidade=n.id and r.tipo='prof') profs,
      (select count(*)::int from usuarios a where a.unidade=n.id and a.papel='adm') adms,
      count(p.id)::int projetos, count(p.id) filter (where (s.dados->>'final') is distinct from 'true')::int abertos,
      count(p.id) filter (where (s.dados->>'final') is distinct from 'true' and p.dados->>'end' < $1)::int atrasados,
      coalesce(sum((p.dados->>'budget')::numeric),0)::float8 previsto,
      (select coalesce(sum((e.dados->>'value')::numeric),0)::float8 from registros e where e.unidade=n.id and e.tipo='exp') gasto
      from unidades n left join registros p on p.unidade=n.id and p.tipo='project' left join registros s on s.tipo='status' and s.unidade=n.id and s.id=p.dados->>'status'
      group by n.id, n.dados order by n.dados->>'name'`, [hoje])).rows.map(({ dados, ...x }) => ({ ...dados, ...x }));
    const admin = (await query("select id,usuario,nome,papel,unidade from usuarios where papel in('super','adm')")).rows.map(x => ({ id: x.id, name: x.nome, login: x.usuario, papel: x.papel, unit: x.unidade }));
    const hist = (await query('select h.id,h.quando,h.usuario,h.acao,h.detalhe,h.unidade from historico h order by h.id desc limit 500')).rows;
    return { rev, unit, admin, hist };
  },
  async salvar({ tipo, id, dados }, { u, uni }) {
    if (tipo === 'admin') { soSuper(u); return salvarAcesso(u, id, dados); }
    if (tipo === 'unit') { soSuper(u); return salvarUnidade(u, id, dados); }
    if (!Object.hasOwn(CAMPOS, tipo)) falha(400, 'Cadastro desconhecido.');
    if (!['item', 'exp'].includes(tipo)) soAdm(u);
    const v = limpar(tipo, dados), senha = tipo === 'prof' && dados.senha ? await cifrar(senhaOk(dados.senha)) : null;
    const login = tipo === 'prof' && dados.login ? usuarioOk(dados.login) : null, nid = id ? String(id) : novoId();
    await transacao(async q => {
      const antes = id ? await existe(q, uni, tipo, nid, 'Cadastro') : null; let det = v.name;
      if (tipo === 'project') {
        if (v.end < v.start) falha(400, 'A previsão de término não pode ser antes do início.');
        await existe(q, uni, 'prof', v.prof, 'Profissional'); await existe(q, uni, 'status', v.status, 'Status');
        Object.assign(v, { progress: antes?.progress ?? 0, log: antes?.log ?? [] });
      } else if (tipo === 'exp') {
        if (antes) { await meuProjeto(q, u, uni, antes.project); v.project = antes.project; }
        const p = await meuProjeto(q, u, uni, v.project), it = await existe(q, uni, 'item', v.item, 'Serviço ou produto');
        det = `${it.name}, ${reais(v.value)}, em ${p.name}` + (antes && antes.value !== v.value ? ` (antes ${reais(antes.value)})` : '');
        Object.assign(v, { by: antes?.by ?? (ehAdm(u) ? 'adm' : u.prof), at: antes?.at ?? new Date().toISOString() });
      } else {
        if (tipo === 'item' && !ehAdm(u)) v.off = antes?.off ?? false;
        const l = (await q('select id,dados from registros where unidade=$1 and tipo=$2', [uni, tipo])).rows;
        if (l.some(x => x.id !== nid && norm(x.dados.name) === norm(v.name))) falha(400, 'Já existe um cadastro com esse nome.');
      }
      await gravar(q, uni, tipo, nid, v);
      if (tipo === 'prof') {
        const c = (await q('select id from usuarios where prof=$1', [nid])).rows[0];
        if (!login) { if (senha) falha(400, 'Informe o usuário de acesso junto com a senha.'); if (c) await q('delete from usuarios where id=$1', [c.id]); }
        else {
          await livre(q, login, c?.id);
          if (c) { await q('update usuarios set usuario=$2,nome=$3,hash=coalesce($4,hash) where id=$1', [c.id, login, v.name, senha]); if (senha || v.off) await q('delete from sessoes where usuario=$1', [c.id]); }
          else { if (!senha) falha(400, 'Crie uma senha para esse usuário.'); await q("insert into usuarios(id,usuario,nome,hash,papel,prof,unidade) values($1,$2,$3,$4,'prof',$5,$6)", [novoId(), login, v.name, senha, nid, uni]); }
        }
      }
      await anotar(q, u, uni, (antes ? 'Alterou ' : 'Cadastrou ') + ROT[tipo], det);
    });
    return { id: nid };
  },
  async excluir({ tipo, id }, { u, uni }) {
    id = String(id ?? '');
    await transacao(async q => {
      if (tipo === 'exp') {
        const x = await existe(q, uni, 'exp', id, 'Gasto'), p = await meuProjeto(q, u, uni, x.project), it = await um(q, uni, 'item', x.item);
        await q("delete from registros where unidade=$1 and tipo='exp' and id=$2", [uni, id]);
        return anotar(q, u, uni, 'Excluiu gasto', `${it?.name ?? 'Item'}, ${reais(x.value)}, em ${p.name}`);
      }
      if (tipo === 'admin') {
        soSuper(u); if (id === u.id) falha(400, 'Você não pode excluir o seu próprio acesso.');
        const r = await q("delete from usuarios where id=$1 and papel in('super','adm') returning nome,unidade", [id]);
        return r.rowCount && anotar(q, u, r.rows[0].unidade, 'Excluiu acesso', r.rows[0].nome);
      }
      if (tipo === 'unit') {
        soSuper(u); await q('lock table unidades in exclusive mode');
        const n = (await q('select dados from unidades where id=$1', [id])).rows[0] ?? falha(404, 'Unidade não encontrada.');
        if ((await q("select 1 from registros where unidade=$1 and tipo in('project','prof') union all select 1 from usuarios where unidade=$1 limit 1", [id])).rows.length) falha(400, 'Esta unidade tem cadastros ou acessos. Marque como inativa para bloquear o uso sem perder os dados.');
        if ((await q('select count(*)::int n from unidades')).rows[0].n < 2) falha(400, 'O sistema precisa ter pelo menos uma unidade.');
        await q('delete from registros where unidade=$1', [id]); await q('delete from unidades where id=$1', [id]);
        return anotar(q, u, null, 'Excluiu unidade', n.dados.name);
      }
      soAdm(u);
      if (!['project', 'prof', 'status', 'item'].includes(tipo)) falha(400, 'Cadastro desconhecido.');
      const x = await existe(q, uni, tipo, id, 'Cadastro');
      if (tipo === 'project') await q("delete from registros where unidade=$1 and tipo='exp' and dados->>'project'=$2", [uni, id]);
      else {
        const uso = await q(`select 1 from registros where unidade=$1 and tipo=$2 and dados->>'${tipo}'=$3 limit 1`, [uni, tipo === 'item' ? 'exp' : 'project', id]);
        if (uso.rows.length) falha(400, 'Este cadastro está em uso e não pode ser excluído.');
        if (tipo === 'prof') await q('delete from usuarios where prof=$1', [id]);
      }
      await q('delete from registros where unidade=$1 and tipo=$2 and id=$3', [uni, tipo, id]);
      await anotar(q, u, uni, 'Excluiu ' + ROT[tipo], x.name);
    });
    return {};
  },
  async andamento(d, { u, uni }) {
    const p = Number.isInteger(d.p) && d.p >= 0 && d.p <= 100 ? d.p : falha(400, 'Andamento inválido.');
    await transacao(async q => {
      await q("select 1 from registros where unidade=$1 and tipo='project' and id=$2 for update", [uni, String(d.project)]);
      const x = await meuProjeto(q, u, uni, d.project), n = txt(300)(d.n);
      await gravar(q, uni, 'project', String(d.project), { ...x, progress: p, log: [...(x.log || []), { id: novoId(), d: data(d.d, 'data'), p, n, by: ehAdm(u) ? 'adm' : u.prof }] });
      await anotar(q, u, uni, 'Registrou andamento', `${x.name}: ${p}%` + (n ? `, ${n}` : ''));
    });
    return {};
  },
  async excluir_andamento(d, { u, uni }) {
    await transacao(async q => {
      await q("select 1 from registros where unidade=$1 and tipo='project' and id=$2 for update", [uni, String(d.project)]);
      const x = await meuProjeto(q, u, uni, d.project), log = (x.log || []).filter(l => l.id !== d.id);
      await gravar(q, uni, 'project', String(d.project), { ...x, log, progress: log.at(-1)?.p ?? 0 });
      await anotar(q, u, uni, 'Excluiu andamento', x.name);
    });
    return {};
  },
};
async function livre(q, login, id) { const r = (await q('select id from usuarios where usuario=$1', [login])).rows[0]; if (r && r.id !== id) falha(400, 'Esse nome de usuário já está em uso.'); }
// Acessos de administrador (de uma unidade) e de superusuário
async function salvarAcesso(u, id, d) {
  const nome = txt(150, 1)(d?.name, 'nome'), login = usuarioOk(d?.login), senha = d?.senha ? await cifrar(senhaOk(d.senha)) : null, nid = id ? String(id) : novoId();
  const papel = d?.papel === 'super' ? 'super' : 'adm', uni = papel === 'super' ? null : String(d?.unit ?? '');
  if (id === u.id && papel !== 'super') falha(400, 'Você não pode retirar o seu próprio acesso de superusuário.');
  await transacao(async q => {
    if (uni !== null && !(await q('select 1 from unidades where id=$1', [uni])).rows.length) falha(400, 'Escolha a unidade desse administrador.');
    await livre(q, login, nid);
    if (id) {
      const r = await q("update usuarios set nome=$2,usuario=$3,hash=coalesce($4,hash),papel=$5,unidade=$6 where id=$1 and papel in('super','adm')", [nid, nome, login, senha, papel, uni]); if (!r.rowCount) falha(404, 'Acesso não encontrado.');
      if (senha && id !== u.id) await q('delete from sessoes where usuario=$1', [nid]);
    } else { if (!senha) falha(400, 'Crie uma senha para esse acesso.'); await q('insert into usuarios(id,usuario,nome,hash,papel,unidade) values($1,$2,$3,$4,$5,$6)', [nid, login, nome, senha, papel, uni]); }
    await anotar(q, u, uni, (id ? 'Alterou ' : 'Cadastrou ') + (papel === 'super' ? 'superusuário' : 'administrador'), nome);
  });
  return { id: nid };
}
async function salvarUnidade(u, id, d) {
  const v = limpar('unit', d), nid = id ? String(id) : novoId();
  await transacao(async q => {
    await q('lock table unidades in exclusive mode');
    const l = (await q('select id,dados from unidades')).rows;
    if (l.some(x => x.id !== nid && norm(x.dados.name) === norm(v.name))) falha(400, 'Já existe uma unidade com esse nome.');
    if (id) { const r = await q('update unidades set dados=$2 where id=$1', [nid, JSON.stringify(v)]); if (!r.rowCount) falha(404, 'Unidade não encontrada.'); }
    else { await q('insert into unidades(id,dados) values($1,$2)', [nid, JSON.stringify(v)]); for (const s of Object.values(DADOS.status)) await gravar(q, nid, 'status', novoId(), s); }
    await anotar(q, u, nid, id ? 'Alterou unidade' : 'Cadastrou unidade', v.name + (v.off ? ' (inativa)' : ''));
  });
  return { id: nid };
}
// Depois de 6 erros em 15 minutos, bloqueia novas tentativas
async function freio(chave, max = 6) { const r = await query("select count(*)::int n from tentativas where chave=$1 and quando>now()-interval '15 minutes'", [chave]); if (r.rows[0].n >= max) falha(429, 'Muitas tentativas. Aguarde 15 minutos e tente de novo.'); }
async function errou(chave) { await query("delete from tentativas where quando<now()-interval '1 day'"); await query('insert into tentativas(chave) values($1)', [chave]); }

const SEM_UNIDADE = [...['inicio', 'instalar', 'entrar', 'sair'], 'trocar_senha', 'painel'];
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
    // O superusuário escolhe a unidade; os demais ficam sempre presos à sua
    let uni = u?.unidade ?? null;
    if (u && ehSuper(u) && !SEM_UNIDADE.includes(acao) && !['admin', 'unit'].includes(d.tipo)) {
      uni = String(d.unidade ?? ''); if (!(await query('select 1 from unidades where id=$1', [uni])).rows.length) falha(400, 'Escolha uma unidade.');
    }
    fim(200, await ACOES[acao](d, { u, uni, req, res, ip }));
  } catch (e) {
    if (e instanceof Erro) return fim(e.status, { erro: e.message });
    if (e.code === 'SEM_BANCO') return fim(503, { erro: 'O banco de dados ainda não foi conectado. Veja o passo 2 das instruções.' });
    if (e.code === '23505') return fim(400, { erro: 'Esse nome de usuário já está em uso.' });
    console.error(e); fim(500, { erro: 'Não foi possível concluir. Tente de novo em instantes.' });
  }
}
