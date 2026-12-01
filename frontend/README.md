# frontend — Dashboard de Monitoramento

Interface web do BeeIA. Exibe ataques em tempo real via WebSocket, gráficos de análise e mapa geográfico dos atacantes; busca com filtros no histórico inteiro, log bruto de cada sessão, relatórios e chat com a IA, e a tela de rotulagem cega.

Em produção: `https://honeypot.mirondev.com:64298/`.

**Stack:** React 18 · Vite · Tailwind CSS · Recharts · Leaflet

---

## Como rodar

```bash
npm install
npm run dev      # http://localhost:5173 (desenvolvimento)
npm run build    # gera dist/ para produção
npm run preview  # testa o build de produção localmente
```

> O backend precisa estar rodando em `http://localhost:8000` antes de abrir o frontend.

O painel abre na tela de login. Informe usuário e senha: `POST /api/login` devolve a chave `BEEIA_API_KEY`, mantida em `sessionStorage` apenas para a sessão da aba (a senha não é guardada). O botão **Sair do painel** remove a chave e encerra o WebSocket. Uma resposta HTTP 401 retorna ao login. `VITE_API_KEY` não é mais utilizada nem embutida no bundle.

Para desenvolvimento sem `BEEIA_API_KEY`, use **Acessar ambiente local**. O servidor precisa aceitar a requisição sem chave; o botão não contorna a autenticação. Este fluxo utiliza a autenticação compartilhada existente, sem criar contas de usuário. Para publicação, consulte [`md-usotcc/proteger-dashboard.md`](../md-usotcc/proteger-dashboard.md).

O layout responsivo tem cinco páginas: **Visão geral**, **Ataques** (Central de ataques), **Mapa de ameaças**, **Relatórios com IA** e **Rotulagem**. A Central de ataques filtra no servidor (`/api/attacks/search`), então a busca vale para o histórico inteiro e não só para as sessões carregadas no feed. Todos os horários são exibidos em America/Sao_Paulo.

---

## Estrutura

```
src/
├── App.jsx                   ← layout principal e gerenciamento de estado
├── main.jsx                  ← entrada React
├── index.css                 ← Tailwind + estilos globais
│
├── components/
│   ├── Login.jsx             ← login por usuário e senha
│   ├── Overview.jsx          ← 4 cards de métricas
│   ├── AttackFeed.jsx        ← tabela de ataques em tempo real
│   ├── AttackExplorer.jsx    ← Central de ataques: filtros no histórico inteiro
│   ├── SessionTerminal.jsx   ← log bruto da sessão em formato de terminal
│   ├── IpDetail.jsx          ← o que um IP fez, além do rótulo do modelo
│   ├── Charts.jsx            ← gráfico de barras + donut
│   ├── GeoMap.jsx            ← mapa geográfico (Leaflet)
│   ├── Report.jsx            ← relatório em linguagem natural (LLM)
│   ├── Chat.jsx              ← chat "Pergunte à IA"
│   └── Rotulagem.jsx         ← rotulagem cega da amostra de avaliação
│
├── hooks/
│   └── useWebSocket.js       ← conexão WebSocket com reconexão automática
│
└── lib/
    ├── api.js                ← sessão de acesso e autenticação de REST/WebSocket
    └── tempo.js              ← horários sempre em America/Sao_Paulo
```

---

## Componentes

### `Overview.jsx` — Cards de métricas

Quatro cards no topo da página, atualizados em tempo real:

| Card | Dado exibido |
|---|---|
| Total de Ataques | Acumulado total + últimas 24h |
| IPs Únicos | Origens distintas detectadas |
| Tipo Predominante | Classe com mais ocorrências |
| IPs Bloqueados | Quantidade bloqueada pelo firewall |

### `AttackFeed.jsx` — Feed de ataques

Tabela que recebe novas linhas via WebSocket conforme os ataques chegam. Exibe:
- IP de origem (fonte monoespaçada)
- Badge colorido por tipo de ataque
- Barra de confiança do modelo (vermelho ≥ 90%, laranja ≥ 70%)
- País de origem
- Horário da sessão
- Botão "Bloquear" para bloqueio manual via API

Cores dos badges:

| Tipo | Cor |
|---|---|
| `brute_force` | Vermelho |
| `command_injection` | Laranja |
| `malware_download` | Roxo |
| `recon` | Azul |

As classes do Dionaea (`service_probe`, `credential_bruteforce`, `connection_flood`, `port_scan`, `exploit_attempt`) também têm cor própria.

### `AttackExplorer.jsx` — Central de ataques

Busca no servidor (`GET /api/attacks/search`) com filtros por honeypot, tipo, país, protocolo, período, confiança, contagens, duração e comportamentos; ordenação e agrupamento (`/api/attacks/group`). Os seletores são preenchidos com os valores que existem no banco (`/api/attacks/filters`). Clicar numa sessão abre o log dela no terminal.

### `SessionTerminal.jsx` — Log da sessão

Desenha o log bruto da sessão (`GET /api/attacks/{session_id}/log`) como um terminal: logins com usuário e senha, comandos como prompt, downloads e, no Dionaea, as conexões. Eventos que só descrevem o protocolo ficam escondidos por padrão. O texto vem do atacante e é sempre escapado pelo React.

### `IpDetail.jsx` — Detalhe de um IP

Mostra o que o IP efetivamente fez (logins, comandos, downloads, portas) a partir de `GET /api/ip/{ip}`, em vez de só o rótulo do classificador.

### `Charts.jsx` — Gráficos

Dois gráficos com Recharts em tema escuro:

- **Barras empilhadas** — ataques por hora nas últimas 12h, agrupados por tipo
- **Donut** — distribuição percentual dos tipos de ataque

### `GeoMap.jsx` — Mapa geográfico

Mapa interativo com a camada escura da Esri (a CARTO passou a exigir chave de API). Cada IP atacante é um círculo colorido pelo tipo de ataque predominante. O raio do círculo cresce com o número de ataques do mesmo IP. Clique no marcador para ver detalhes (IP, cidade, país, tipo, quantidade).

### `Report.jsx` — Relatório em linguagem natural (LLM)

Botão "Gerar Relatório" com seletor de período (24h / 3 dias / 1 semana) que chama `GET /api/report?hours=N` no backend. Renderiza o texto retornado (sumário executivo, análise técnica, recomendações) com um parser leve de markdown (negrito `**texto**` e listas `- item`). Exibe estado de carregamento e erro (ex.: `ANTHROPIC_API_KEY` não configurada no backend → mensagem de erro amigável).

### `Chat.jsx` — Pergunte à IA

Conversa livre sobre os ataques (`POST /api/chat`). A resposta chega em streaming NDJSON (`text`, `tool`, `error`, `done`), e as consultas que a IA fez ao banco aparecem na conversa. O backend aceita até 40 mensagens por conversa e 30 perguntas a cada 10 min por IP.

### `Rotulagem.jsx` — Rotulagem cega

Cada revisor entra com seu nome, vê as evidências de cada sessão da amostra (sem a previsão do modelo) e marca a classe principal, todos os comportamentos observados e uma observação. Mostra o progresso dos dois revisores.

---

## Fluxo de dados

```
Abertura da página
       │
       ├── REST: /api/stats, /api/attacks, /api/attacks/chart, /api/geo
       │         (carrega dados históricos iniciais)
       │
       └── WebSocket: ws://localhost:8000/ws
                 │
                 ├── recebe { type: "stats" }      → atualiza cards
                 ├── recebe { type: "new_attack" } → adiciona linha no feed
                 │                                   atualiza cards e mapa
                 └── recebe { type: "ip_blocked" } → marca linha como bloqueada

A cada 30 segundos: re-fetch REST para sincronizar estado completo
```

### `useWebSocket.js`

Hook que gerencia a conexão WebSocket:
- Conecta automaticamente ao montar o componente
- Reconecta após 5 segundos se a conexão cair
- Expõe o status `connected` (booleano) para o indicador no header

---

## Proxy de desenvolvimento

O `vite.config.js` configura proxy para que as chamadas `/api/*` e `/ws` sejam redirecionadas para `http://localhost:8000`, evitando problemas de CORS durante o desenvolvimento:

```js
proxy: {
  '/api': 'http://localhost:8000',
  '/ws':  { target: 'ws://localhost:8000', ws: true },
}
```

Em produção, configure um proxy reverso (Nginx) para o mesmo efeito.

---

## Dependências

| Pacote | Versão | Uso |
|---|---|---|
| `react` + `react-dom` | 18.x | Framework UI |
| `recharts` | 2.x | Gráficos de barras e donut |
| `react-leaflet` + `leaflet` | 4.x + 1.9 | Mapa interativo |
| `lucide-react` | 0.4x | Ícones (Shield, Globe, Wifi…) |
| `tailwindcss` | 3.x | Utilitários CSS |
| `vite` | 5.x | Bundler e dev server |
