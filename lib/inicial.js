// Código usado uma única vez, para criar o primeiro administrador (aqui só a versão cifrada)
export const CODIGO_HASH='0b3a2369c08b9cee0e51238501fa51c3ce96d7ebc26c271bc114257c4460d152';
// Status iniciais, gravados junto com o primeiro administrador
export const DADOS={
 "status": {
  "planejamento": {
   "name": "Em planejamento",
   "order": 1,
   "color": "#8a94a3",
   "final": false
  },
  "aprovacao": {
   "name": "Aguardando aprovação",
   "order": 2,
   "color": "#f0a400",
   "final": false
  },
  "obra": {
   "name": "Em obra",
   "order": 3,
   "color": "#2f7de1",
   "final": false
  },
  "parado": {
   "name": "Parado",
   "order": 4,
   "color": "#d93a3a",
   "final": false
  },
  "concluido": {
   "name": "Concluído",
   "order": 5,
   "color": "#16a05d",
   "final": true
  }
 }
};
