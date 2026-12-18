# Novos Projetos de Casas

Sistema de custos e andamento de projetos de casas, com login de administrador e de profissional.

- **Administração:** cadastra projetos, profissionais (com usuário e senha), status, serviços e produtos, e consulta todos os valores.
- **Profissional:** vê só os próprios projetos, lança gastos, registra o andamento e cadastra serviços e produtos.

## Colocar no ar na Vercel

1. Em vercel.com/new, importe este repositório e clique em **Deploy**.
2. No projeto, abra **Storage** e conecte um banco Postgres (Neon). A variável `DATABASE_URL` é preenchida sozinha.
3. Em **Deployments**, clique em **Redeploy**.
4. Abra o endereço do sistema e crie o administrador com o código de instalação, que é entregue à parte.

Nunca coloque senhas, o código de instalação ou o endereço do banco neste repositório.

## Estrutura

- `public/index.html`: telas
- `api/app.js`: servidor, login e permissões
- `lib/banco.js`: conexão com o banco e criação das tabelas
- `lib/inicial.js`: status iniciais
