# BeeIA — Análise de Ameaças em Sistemas Ciber-Físicos usando Honeypots e IA

**TCC — IESB 2026/1**  
Caio Silveira Guimarães Souza & Mayron Malaquias Oliveira  
Orientador: Prof. Pablo Coelho Ferreira

---

## O que é este projeto

O BeeIA é um sistema de monitoramento de ameaças cibernéticas que combina quatro tecnologias:

- **Honeypots Cowrie e Dionaea** — iscas de rede que atraem e registram ataques reais: Cowrie (SSH/Telnet) e Dionaea (SMB/FTP/MSSQL/MQTT e outros serviços vulneráveis emulados, foco em captura de malware)
- **Machine Learning** — classifica cada sessão de ataque automaticamente por tipo (um modelo por honeypot: o do Cowrie usa 13 features e foi treinado com dados sintéticos; o do Dionaea usa 7 features e foi retreinado com tráfego real)
- **LLM** — gera relatórios em linguagem natural (sumário executivo, análise técnica, recomendações) a partir dos dados agregados, e responde perguntas sobre os ataques no chat "Pergunte à IA"
- **Dashboard em tempo real** — exibe ataques, gráficos e mapa geográfico conforme chegam; tem busca com filtros no histórico inteiro, log bruto de cada sessão em formato de terminal e a tela de rotulagem cega

### Situação atual (30/11/2026)

- Em produção na AWS (EC2 t3.micro) desde **22/08/2026**; sessões gravadas no banco desde **06/09/2026**.
- Até 12/11/2026: **82.166 sessões** de **12.037 IPs** e **151 países** (85,8% Cowrie, 14,2% Dionaea).
- Rotulagem cega de 200 sessões feita pelos dois revisores na tela de rotulagem; a apuração das métricas sobre dados reais ainda não foi incorporada ao artigo.
- Artigo final: `BeeIA_Artigo_TCC2_v9` (PDF). Banner: `BeeIA_Banner_80x120-v1` (PDF).

---

## Acesso ao dashboard publicado

O dashboard do BeeIA está disponível em **[https://honeypot.mirondev.com:64298/](https://honeypot.mirondev.com:64298/)** (endereço informado pela equipe em 08/09/2026).

Esse é o link para apresentação ao orientador e avaliação pelo navegador, sem instalação local. Mantenha `https://` e a porta `64298` no endereço. Caso seja solicitado login, obtenha as credenciais com a equipe; elas não devem ser registradas no repositório.

Para os detalhes de configuração do acesso, consulte o [guia de proteção do dashboard](md-usotcc/proteger-dashboard.md).

## Arquitetura e fluxo de dados

```
┌──────────────────────────────────────────────────────────────────────┐
│  PREPARAÇÃO (offline — feito uma vez antes de subir o sistema)       │
│                                                                      │
│  data_pipeline/generate_logs.py                                      │
│       │  gera sessões sintéticas realistas (4 classes de ataque)     │
│       ↓                                                              │
│  data/dataset/cowrie_logs.jsonl + session_labels.csv                 │
│       │                                                              │
│       ↓                                                              │
│  data_pipeline/extract_features.py                                   │
│       │  agrupa por sessão, extrai 13 features numéricas             │
│       ↓                                                              │
│  data/dataset/training_features.csv                                  │
│       │                                                              │
│       ↓                                                              │
│  ml/cowrie/train.py                                                  │
│       │  treina Random Forest com validação cruzada 5-fold           │
│       ↓                                                              │
│  ml/cowrie/models/cowrie_rf.joblib   ←── modelo salvo               │
└──────────────────────────────────────────────────────────────────────┘

┌──────────────────────────────────────────────────────────────────────┐
│  PRODUÇÃO (tempo real — após docker compose up)                      │
│                                                                      │
│  Cowrie (container)          Dionaea (container)                    │
│       │  SSH/Telnet               │  SMB/FTP/MSSQL/MQTT/...         │
│       ↓                           ↓                                  │
│  data/cowrie/log/cowrie.json   data/dionaea/log/dionaea.json        │
│       │                           │       (volumes compartilhados)  │
│       ↓ tail contínuo             ↓ tail contínuo                    │
│  backend/log_watcher.py (Cowrie watcher + Dionaea watcher)          │
│       │  agrupa eventos por session_id                               │
│       │  evento de fim de sessão → dispara classificação             │
│       ↓                                                              │
│  backend/classifier.py         backend/dionaea_classifier.py        │
│       │  13 features               │  7 features                    │
│       │  cowrie_rf.joblib          │  dionaea_real_rf.joblib         │
│       ↓                           ↓                                  │
│       └──────────┬────────────────┘                                  │
│                   ↓                                                  │
│       ├──→ backend/database.py    salva no SQLite (data/beeia.db)   │
│       ├──→ backend/geo.py         geolocaliza o IP (ip-api.com)     │
│       ├──→ backend/firewall.py    bloqueia IPs (confiança ≥ 95%)    │
│       ├──→ backend/llm.py         gera relatório sob demanda        │
│       ├──→ backend/chat.py        chat com a IA (consulta o banco)  │
│       └──→ WebSocket              transmite para o dashboard         │
│                                           │                          │
│                                           ↓                          │
│                                   frontend/  (React + Vite)          │
│                                   ├── cards de métricas              │
│                                   ├── feed de ataques ao vivo        │
│                                   ├── central de ataques (filtros)   │
│                                   ├── log da sessão em terminal      │
│                                   ├── gráficos (barras + donut)      │
│                                   ├── mapa geográfico (Leaflet)      │
│                                   ├── relatório + chat com a IA      │
│                                   └── rotulagem cega                 │
└──────────────────────────────────────────────────────────────────────┘
```

---

## Estrutura do repositório

```
beeia/
├── docker/                    # Configurações dos containers
│   ├── cowrie/                #   Honeypot SSH/Telnet
│   ├── nginx/                 #   Proxy reverso
│   └── tpotinit/              #   Inicialização do ambiente
│                               #   (dionaea usa a imagem oficial do T-Pot direto no compose)
│
├── data_pipeline/             # Geração e processamento de dados para treino
│   ├── generate_logs.py               #   Gera logs sintéticos no formato Cowrie
│   ├── extract_features.py            #   Extrai features por sessão do Cowrie (JSONL → CSV)
│   ├── build_dataset.py               #   Orquestra os dois passos acima (Cowrie)
│   ├── generate_dionaea_logs.py       #   Gera logs sintéticos no formato Dionaea
│   ├── extract_dionaea_features.py    #   Extrai features por sessão do Dionaea (JSONL → CSV)
│   └── build_dionaea_dataset.py       #   Orquestra os dois passos acima (Dionaea)
│
├── ml/
│   ├── cowrie/                # Modelo ML específico do Cowrie (13 features)
│   │   ├── train.py           #   Treina o classificador (RF, SVM ou XGBoost)
│   │   ├── requirements.txt
│   │   └── models/            #   Modelos salvos (gitignored)
│   └── dionaea/                # Modelo ML específico do Dionaea
│       ├── train.py           #   Treino com dados sintéticos (10 features)
│       ├── train_real.py      #   Treino com tráfego real rotulado (7 features) — modelo em produção
│       ├── requirements.txt
│       └── models/            #   Modelos salvos (gitignored)
│
├── backend/                   # API FastAPI
│   ├── main.py                #   App principal, rotas REST, WebSocket
│   ├── classifier.py          #   Carrega modelo do Cowrie e classifica sessões
│   ├── dionaea_classifier.py  #   Carrega modelo do Dionaea e classifica sessões
│   ├── log_watcher.py         #   Monitora logs em tempo real (genérico, um por honeypot)
│   ├── database.py            #   SQLite — ataques (Cowrie + Dionaea) e IPs bloqueados
│   ├── firewall.py            #   Bloqueia IPs (iptables / netsh)
│   ├── geo.py                 #   Geolocalização de IPs
│   ├── llm.py                 #   Relatórios em linguagem natural (API Anthropic)
│   ├── chat.py                #   Chat "Pergunte à IA" (ferramentas somente-leitura sobre o banco)
│   ├── filtros.py             #   Filtros da busca (Central de ataques e chat)
│   ├── sessao_log.py          #   Lê o log bruto de uma sessão (busca binária no log do honeypot)
│   ├── rotulagem.py           #   Rotulagem cega da amostra de avaliação
│   ├── auth.py                #   Login e API key
│   ├── ratelimit.py           #   Rate limiting por IP
│   ├── tests/                 #   Testes (pytest)
│   └── requirements.txt
│
├── frontend/                  # Dashboard React + Vite
│   └── src/
│       ├── App.jsx
│       ├── components/
│       │   ├── Login.jsx           #   Tela de login
│       │   ├── Overview.jsx        #   Cards de métricas
│       │   ├── AttackFeed.jsx      #   Feed de ataques em tempo real
│       │   ├── AttackExplorer.jsx  #   Central de ataques: busca com filtros no histórico inteiro
│       │   ├── SessionTerminal.jsx #   Log bruto da sessão em formato de terminal
│       │   ├── IpDetail.jsx        #   Detalhe de um IP
│       │   ├── Charts.jsx          #   Gráficos (Recharts)
│       │   ├── GeoMap.jsx          #   Mapa geográfico (Leaflet)
│       │   ├── Report.jsx          #   Relatório em linguagem natural (LLM)
│       │   ├── Chat.jsx            #   Chat "Pergunte à IA"
│       │   └── Rotulagem.jsx       #   Rotulagem cega
│       ├── hooks/
│       │   └── useWebSocket.js
│       └── lib/
│           ├── api.js
│           └── tempo.js            #   Exibe todos os horários em America/Sao_Paulo
│
├── data/                      # Dados gerados (gitignored)
│   ├── cowrie/log/            #   Logs brutos do Cowrie
│   ├── dionaea/log/           #   Logs brutos do Dionaea
│   ├── dataset/               #   CSVs de treino
│   └── beeia.db               #   Banco SQLite de ataques
│
├── md-usotcc/                 # Tutoriais de uso
├── docker-compose.yml
├── .env                        # Não versionado — copie de .env.example
└── .env.example

---

## Pré-requisitos

| Ferramenta | Versão mínima | Para quê |
|---|---|---|
| Docker + Compose | 24 + v2 | Subir o Cowrie |
| Python | 3.11+ | Backend, ML, data pipeline |
| Node.js | 18+ | Frontend |

> O sistema foi desenvolvido para rodar em **Linux**. No Windows, use **WSL2** para o Docker e o backend.

---

## Como rodar — passo a passo

### Passo 1 — Gerar o dataset de treino

```bash
cd data_pipeline
python build_dataset.py --sessions 500          # Cowrie
python build_dionaea_dataset.py --sessions 500  # Dionaea
```

Isso cria em `data/dataset/`:
- `cowrie_logs.jsonl` / `dionaea_logs.jsonl` — sessões sintéticas por honeypot
- `session_labels.csv` / `dionaea_session_labels.csv` — rótulos por sessão
- `training_features.csv` (13 features) / `dionaea_training_features.csv` (10 features)

> Em produção, o Dionaea usa o modelo retreinado com tráfego real (`train_real.py`, 7 features). O modelo sintético do Dionaea colapsou diante do tráfego real (99,2% das sessões numa única classe); ver Seção 5.5 do artigo.

### Passo 2 — Treinar os modelos de ML

```bash
cd ml/cowrie   && pip install -r requirements.txt && python train.py
cd ../dionaea  && pip install -r requirements.txt && python train.py
```

Gera `ml/cowrie/models/cowrie_rf.joblib` e `ml/dionaea/models/dionaea_rf.joblib` com as métricas (F1-macro sob validação cruzada). Em produção, o backend carrega `dionaea_real_rf.joblib`, gerado por `ml/dionaea/train_real.py`. **O modelo do Dionaea é opcional** — se ausente, o backend sobe normalmente só com o Cowrie ativo.

### Passo 3 — Subir os Honeypots

```bash
# Configure as credenciais de acesso web no .env
# (veja instruções em md-usotcc/rodar-cowrie.md)

docker compose up -d
```

O Cowrie começa a escutar nas portas 22 (SSH) e 23 (Telnet); o Dionaea nas portas dos serviços emulados (21, 445, 1433, 1883, 3306, entre outras — ver `docker-compose.yml`).

### Passo 4 — Iniciar o Backend

```bash
cd backend
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000
```

### Passo 5 — Iniciar o Frontend

```bash
cd frontend
npm install
npm run dev
```

Acesse `http://localhost:5173`.

---

## Retreinamento com dados reais

Após os honeypots coletarem ataques reais, é possível retreinar os modelos com dados autênticos (mesmo fluxo para os dois):

**Dionaea (feito em setembro/2026):** as sessões reais de 22/08 a 06/09 foram rotuladas por regras (`data_pipeline/label_dionaea_real.py`, seis classes) e o modelo foi retreinado só com as 7 features que o backend extrai em tempo real:

```bash
cd ml/dionaea && python train_real.py   # lê data/captura_real/dionaea_real_labeled.csv
```

Resultado: F1-macro de 0,868; sem as features que definem os rótulos, 0,826.

**Cowrie (pendente):** ainda usa o modelo sintético. O fluxo previsto é o mesmo:

```bash
cd data_pipeline
python extract_features.py          # lê data/cowrie/log/cowrie.json
cd ../ml/cowrie && python train.py --dataset ../../data/dataset/real_features.csv
```

A avaliação com rótulos humanos (amostra de 200 sessões, rotulagem cega) está descrita em [`md-usotcc/coleta-e-avaliacao.md`](md-usotcc/coleta-e-avaliacao.md).

---

## Segurança — antes de publicar

Os honeypots são feitos para ficar públicos; **o dashboard/API não são**. Antes de expor o sistema fora da sua máquina:

1. Defina `BEEIA_API_KEY`, `BEEIA_LOGIN_USER` e `BEEIA_LOGIN_PASSWORD_HASH` no `.env`. O painel pede usuário e senha, e `POST /api/login` devolve a chave (desde 10/09/2026 a chave não é mais embutida no bundle; `VITE_API_KEY` não é usada).
2. Ajuste `CORS_ORIGINS` no `.env` para o domínio real do dashboard.
3. Não exponha a porta 8000 do backend diretamente — use o proxy reverso nginx com TLS (`docker/nginx/dist/conf/beeia.conf`, porta 64298).
4. Bloqueie a porta 8000 para acesso externo no firewall do host.

Rate limiting já vem ativo por padrão (60 req/min geral, 5 a cada 10 min em `/api/report`, 30 perguntas a cada 10 min em `/api/chat`, 5 tentativas a cada 5 min em `/api/login`). Guia completo: [`md-usotcc/proteger-dashboard.md`](md-usotcc/proteger-dashboard.md).

Para publicar numa instância real (AWS EC2, tier gratuito) — incluindo domínio próprio e certificado confiável via Let's Encrypt — veja [`md-usotcc/publicar-aws.md`](md-usotcc/publicar-aws.md) e [`Docs/Process/13-deploy-publicacao-aws.md`](Docs/Process/13-deploy-publicacao-aws.md).

---

## Documentação específica por módulo

| Módulo | README |
|---|---|
| Pipeline de dados | [data_pipeline/README.md](data_pipeline/README.md) |
| Modelo ML (Cowrie) | [ml/cowrie/README.md](ml/cowrie/README.md) |
| Modelo ML (Dionaea) | [ml/dionaea/README.md](ml/dionaea/README.md) |
| Backend (API) | [backend/README.md](backend/README.md) |
| Frontend (Dashboard) | [frontend/README.md](frontend/README.md) |
| **Documento consolidado para o TCC2** (rascunho de 06/09; a versão final é o PDF v9) | [Docs/artigo-tcc2-consolidado.md](Docs/artigo-tcc2-consolidado.md) |
| **Conteúdo do banner** (rascunho de 06/09; a versão final é o PDF v1) | [Docs/banner-tcc.md](Docs/banner-tcc.md) |
| Coleta e avaliação dos classificadores | [md-usotcc/coleta-e-avaliacao.md](md-usotcc/coleta-e-avaliacao.md) |
| Contenção de saída, integridade e alertas | [md-usotcc/contencao-e-alertas.md](md-usotcc/contencao-e-alertas.md) |
| Laboratório: diagnóstico entre as duas VMs | [md-usotcc/laboratorio.md](md-usotcc/laboratorio.md) |
| Roteiro da apresentação (Resultados e Conclusões) | [md-usotcc/apresentacao-resultados-conclusoes.md](md-usotcc/apresentacao-resultados-conclusoes.md) |
| Documentação por processo | [Docs/Process/](Docs/Process/README.md) |
| Guia: proteger o dashboard antes de publicar | [md-usotcc/proteger-dashboard.md](md-usotcc/proteger-dashboard.md) |
| Guia: publicar numa instância AWS EC2 | [md-usotcc/publicar-aws.md](md-usotcc/publicar-aws.md) |

---

## Tecnologias

| Camada | Tecnologias |
|---|---|
| Honeypots | Cowrie 2.x (SSH/Telnet), Dionaea (SMB/FTP/MSSQL/MQTT/...), Docker |
| Data Pipeline | Python (stdlib) |
| Machine Learning | scikit-learn (Random Forest, SVM), XGBoost — um modelo por honeypot |
| LLM | API Anthropic: relatórios com `claude-haiku-4-5`; chat "Pergunte à IA" com `claude-opus-5-5` |
| Backend | FastAPI, SQLite, WebSocket, pytest |
| Frontend | React 18, Vite, Tailwind CSS, Recharts, Leaflet |

---

## Cronograma original (2026/1)

> Cronograma do TCC1, mantido como registro. O projeto seguiu para o TCC2: implantação na AWS em 22/08/2026, coleta real a partir de 06/09/2026 e artigo final (v9) com dados até 12/11/2026. Situação atual em [Docs/Process/11-cronograma-e-status.md](Docs/Process/11-cronograma-e-status.md).

| Entrega | Data |
|---|---|
| Documentação Inicial | 02/04/2026 |
| Infraestrutura e Honeypot | 05/04/2026 |
| Base de Dados e Dataset | 12/04/2026 |
| Machine Learning | 26/04/2026 |
| Interface e API | 10/05/2026 |
| Relatório de Resultados | 17/05/2026 |
| Prévia da Defesa | 24/05/2026 |
| Versão Final do TCC | 07/06/2026 |
