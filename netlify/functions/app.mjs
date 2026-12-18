// Adaptador: faz o mesmo servidor (api/app.js) rodar na Netlify
import handler from '../../api/app.js';

export default async (request, context) => {
  const headers = Object.fromEntries(request.headers);
  // Endereço do site e IP vêm da própria Netlify, nunca do que o visitante enviar
  headers['x-forwarded-host'] = new URL(request.url).host;
  headers['x-real-ip'] = context.ip || 'desconhecido';
  let body; try { body = await request.json(); } catch { body = undefined; }
  const saida = new Headers(); let texto = '';
  const res = { statusCode: 200, setHeader: (k, v) => saida.set(k, v), end: t => { texto = t ?? ''; } };
  await handler({ method: request.method, headers, body }, res);
  return new Response(texto, { status: res.statusCode, headers: saida });
};
export const config = { path: '/api/app' };
