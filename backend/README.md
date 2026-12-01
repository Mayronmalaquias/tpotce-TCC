# backend — API FastAPI

Núcleo de processamento do BeeIA. Recebe os logs brutos do Cowrie e do Dionaea, classifica os ataques com os modelos de ML de cada honeypot, persiste no banco, geolocaliza os IPs, bloqueia atacantes via firewall e transmite tudo em tempo real para o dashboard.

---

## Como rodar

```bash
pip install -r requirements.txt
uvicorn main:app --host 0.0.0.0 --port 8000

# Modo desenvolvimento (recarrega ao salvar)
uvicorn main:app --reload --host 0.0.0.0 --port 8000
```

> O modelo `ml/cowrie/models/cowrie_rf.joblib` precisa existir antes de iniciar.
> Execute `cd ml/cowrie && python train.py` se ainda não treinou.
>
> O modelo do Dionaea (`ml/dionaea/models/dionaea_real_rf.joblib`, treinado com
> tráfego real) é **opcional**: se não existir, o backend loga um aviso e segue
> rodando só com o Cowrie — não quebra o startup. Execute
> `cd ml/dionaea && python train_real.py` para habilitá-lo.

---

## Arquivos

### `main.py` — Aplicação principal

Ponto de entrada. Define todas as rotas REST, o endpoint WebSocket e o ciclo de vida da aplicação (startup/shutdown).

**No startup faz:**
1. Inicializa o banco SQLite (aplica migração de schema se necessário)
2. Carrega o modelo de ML do Cowrie
3. Tenta carregar o modelo do Dionaea e iniciar o `dionaea_watcher` (best-effort — segue sem ele se o modelo não existir)
4. Inicia o `cowrie_watcher` em thread paralela

Os callbacks `_on_session` (Cowrie) e `_on_dionaea_session` (Dionaea) montam o dicionário do ataque e delegam persistência, broadcast via WebSocket e auto-bloqueio ao helper comum `_finalize_attack`.

### `log_watcher.py` — Monitor de logs

Classe genérica reutilizada pelos dois honeypots. Monitora um arquivo JSONL com **tail contínuo** (lê linha por linha conforme são escritas), agrupa eventos por `session_id` e, ao encontrar um evento do conjunto `session_end_events` configurado na instância, entrega a lista completa de eventos ao callback.

```
Honeypot escreve linha → log_watcher lê → acumula eventos por session
→ evento de fim de sessão → envia lista de eventos → classifier.predict()
```

`main.py` instancia duas `LogWatcher`: uma para o Cowrie (`cowrie.session.closed`/`cowrie.session.timeout`, padrão) e outra para o Dionaea (`dionaea.connection.free`, log path e label customizados).

### `classifier.py` — Classificador ML do Cowrie

Carrega `cowrie_rf.joblib` e expõe o método `predict(events)`. Internamente replica a extração de features de `data_pipeline/extract_features.py` para funcionar sem dependência do módulo de pipeline.

Retorna: `{ attack_type, confidence, features }`

### `dionaea_classifier.py` — Classificador ML do Dionaea

Mesmo padrão de `classifier.py`, carregando `ml/dionaea/models/dionaea_real_rf.joblib` (modelo treinado com tráfego real por `ml/dionaea/train_real.py`) e replicando a extração de `data_pipeline/extract_dionaea_real.py`: 7 features (conexões, portas, protocolos, duração, intervalo médio e mínimo entre conexões, tentativas de login). O log real do Dionaea não tem campo de sessão; o `LogWatcher` agrupa as conexões por IP de origem numa janela curta.

O modelo sintético (`dionaea_rf.joblib`, 10 features) continua disponível, mas prevê uma única classe no tráfego real (Seção 5.5 do artigo).

### `database.py` — Banco de dados

SQLite puro (sem ORM). Duas tabelas:

- **`attacks`** — cada sessão classificada, de qualquer honeypot (`honeypot` = `cowrie`/`dionaea`), com o superconjunto de features comportamentais das duas fontes e metadados
- **`blocked_ips`** — IPs bloqueados com timestamp e motivo

Colunas adicionadas após o schema original (`honeypot`, `protocol`, `connection_count`, `unique_ports`, `has_shellcode`) são aplicadas via `ALTER TABLE` em `database.init()` — bancos `data/beeia.db` criados antes da integração do Dionaea são migrados automaticamente na primeira execução.

### `firewall.py` — Bloqueio de IPs

Detecta o sistema operacional e executa o comando correto:

| SO | Comando |
|---|---|
| Linux | `iptables -I INPUT -s <IP> -j DROP` |
| Windows | `netsh advfirewall firewall add rule ...` |

O auto-bloqueio é disparado quando a confiança do modelo ≥ 95% (configurável via `AUTO_BLOCK_THRESHOLD` no `.env`). **Durante a coleta real ele ficou desativado de propósito**, porque bloquear o atacante interromperia a captura.

### `geo.py` — Geolocalização

Consulta `ip-api.com` (gratuito, sem chave de API, limite de 45 req/min). Mantém cache em memória para evitar requisições repetidas e respeita o rate limit com intervalo mínimo de 1.4 segundos entre chamadas. IPs privados são ignorados automaticamente.

### `llm.py` — Relatórios em linguagem natural

Usa a API da Anthropic (`ANTHROPIC_API_KEY` no `.env`, modelo configurável via `LLM_MODEL`, padrão `claude-haiku-4-5`) para gerar um relatório com sumário executivo, análise técnica e recomendações de mitigação a partir dos dados agregados em `database.get_report_data()`. Não faz nenhuma requisição se `ANTHROPIC_API_KEY` estiver vazia — a rota `/api/report` retorna 503 nesse caso.

### `chat.py` — Chat "Pergunte à IA"

`POST /api/chat` recebe a conversa (`messages`, até 40, começando e terminando com o usuário) e responde em streaming NDJSON (`text`, `reset`, `tool`, `error`, `done`). O modelo (`CHAT_MODEL`, padrão `claude-opus-5-5`, esforço `CHAT_EFFORT`, padrão `low`) consulta o banco por quatro ferramentas somente-leitura — `buscar_sessoes`, `contar_por`, `detalhe_ip`, `resumo_geral` — cujos parâmetros passam pela mesma validação da busca do painel antes de virar SQL. Limite de 30 perguntas a cada 10 min por IP. Sem `ANTHROPIC_API_KEY`, retorna 503.

### `filtros.py` — Filtros da busca

Um modelo Pydantic com tudo o que dá para filtrar (honeypot, tipos, país, protocolo, período, confiança, quantidade de sessões do IP, contagens, duração e comportamentos). É usado por `GET /api/attacks/search` (com `sort`, `order`, `limit`, `offset`), `GET /api/attacks/group` (com `by`) e pelas ferramentas do chat. `GET /api/attacks/filters` devolve os valores existentes no banco para os seletores da tela.

### `sessao_log.py` — Log bruto da sessão

Atende `GET /api/attacks/{session_id}/log` (tela de terminal do painel). O log atual tem centenas de MB e cresce em ordem cronológica, então o módulo faz busca binária pelo horário da sessão e lê só a janela dela; sessões de antes da rotação vêm dos `.gz`. Cowrie é filtrado pelo campo `session`; Dionaea pelo IP no intervalo [início, início + duração]. Nos logs reais da VM, até 0,24 s no maior flood (32.865 conexões).

### `rotulagem.py` — Rotulagem cega

Serve a amostra de 200 sessões para os dois revisores (`/api/rotulagem/*`) sem mostrar a previsão do modelo. Cada revisor marca a classe principal (o comportamento mais grave), todos os comportamentos observados e uma observação. Os rótulos vão para `data/avaliacao/revisao_cega.csv`, nas colunas `rotulo_revisor1` e `rotulo_revisor2`.

### `auth.py` — Login e API key

Protege as rotas REST e o WebSocket com uma chave compartilhada (`BEEIA_API_KEY` no `.env`, header `X-API-Key` ou `?api_key=` no WS). Sem a variável configurada, a API roda sem autenticação (modo dev local — loga um aviso no startup).

`POST /api/login` troca usuário e senha pela chave. A senha é verificada contra `BEEIA_LOGIN_PASSWORD_HASH` (PBKDF2, 600.000 iterações); o usuário fica em `BEEIA_LOGIN_USER`. Limite de 5 tentativas a cada 5 min por IP. **Não é suficiente sozinha para expor o backend publicamente** — ver [`md-usotcc/proteger-dashboard.md`](../md-usotcc/proteger-dashboard.md).

### `ratelimit.py` — Rate limiting

`RateLimiter` em memória, por IP. Aplicado globalmente (60 req/min) via `api_router` em `main.py`, com limites adicionais mais estritos em `/api/report` (5 a cada 10 min), `/api/chat` (30 a cada 10 min), ambos para evitar gasto descontrolado de créditos da API da Anthropic, e `/api/login` (5 a cada 5 min).

### `tests/` — Testes

```bash
cd backend && python -m pytest tests
```

Cobrem busca e filtros, log da sessão, login, rotulagem, detalhe de IP, log watcher, sessão sintetizada do Dionaea e rate limit atrás de proxy.

---

## Rotas da API

| Método | Rota | Descrição |
|---|---|---|
| `POST` | `/api/login` | Usuário e senha → API key (única rota sem chave) |
| `GET` | `/api/stats` | Totais, IPs únicos, tipo predominante, bloqueados, contagem por honeypot |
| `GET` | `/api/attacks` | Lista paginada de ataques (`?limit&offset&attack_type&honeypot`) |
| `GET` | `/api/attacks/search` | Busca com filtros no histórico inteiro (`sort`, `order`, `limit`, `offset`) |
| `GET` | `/api/attacks/group` | Agrupa os resultados da busca (`by`) |
| `GET` | `/api/attacks/filters` | Valores existentes no banco para os seletores |
| `GET` | `/api/attacks/{session_id}/log` | Log bruto da sessão |
| `GET` | `/api/attacks/chart` | Série temporal por hora (`?hours=24`) |
| `GET` | `/api/attacks/top-ips` | IPs mais ativos (`?limit=10`) |
| `GET` | `/api/ip/{ip}` | Detalhe de um IP |
| `GET` | `/api/geo` | Pontos geográficos para o mapa |
| `GET` | `/api/blocked` | Lista de IPs bloqueados |
| `GET` | `/api/report` | Relatório em linguagem natural via LLM (`?hours=24`) |
| `POST` | `/api/chat` | Chat "Pergunte à IA" (streaming NDJSON) |
| `GET` | `/api/rotulagem/sessoes` | Amostra de avaliação, sem a previsão do modelo |
| `GET` | `/api/rotulagem/progresso` | Progresso dos dois revisores |
| `GET` | `/api/rotulagem/{revisor}` | Rótulos já marcados por um revisor |
| `PUT` | `/api/rotulagem/{revisor}/{session_id}` | Grava o rótulo de uma sessão |
| `POST` | `/api/block/{ip}` | Bloqueia um IP manualmente |
| `DELETE` | `/api/block/{ip}` | Desbloqueia um IP |
| `WS` | `/ws` | WebSocket — eventos em tempo real |

### Eventos WebSocket

O servidor envia mensagens JSON com o campo `type`:

```json
{ "type": "stats",       "data": { "total_attacks": 42, ... } }
{ "type": "new_attack",  "data": { "src_ip": "1.2.3.4", "attack_type": "brute_force", ... } }
{ "type": "ip_blocked",  "data": { "ip": "1.2.3.4" } }
```

O cliente recebe `stats` imediatamente ao conectar, e `new_attack` a cada nova sessão classificada.

---

## Variáveis de ambiente

| Variável | Padrão | Descrição |
|---|---|---|
| `AUTO_BLOCK_THRESHOLD` | `0.95` | Confiança mínima para auto-bloqueio |
| `COWRIE_LOG_PATH` | `data/cowrie/log/cowrie.json` | Caminho do log do Cowrie |
| `DIONAEA_LOG_PATH` | `data/dionaea/log/dionaea.json` | Caminho do log do Dionaea |
| `ANTHROPIC_API_KEY` | — | Chave da API Anthropic para o módulo LLM (`/api/report`) |
| `LLM_MODEL` | `claude-haiku-4-5` | Modelo usado para gerar os relatórios |
| `CHAT_MODEL` | `claude-opus-5-5` | Modelo do chat "Pergunte à IA" (`/api/chat`) |
| `CHAT_EFFORT` | `low` | Esforço de raciocínio do chat (`low` responde mais rápido) |
| `BEEIA_API_KEY` | — (sem auth) | Chave exigida em todas as rotas REST + WS. **Defina antes de expor fora de localhost.** |
| `BEEIA_LOGIN_USER` | — | Usuário do login do painel |
| `BEEIA_LOGIN_PASSWORD_HASH` | — | Hash PBKDF2 da senha (gerado por `hash_password` em `auth.py`) |
| `CORS_ORIGINS` | `http://localhost:5173` | Origens autorizadas via CORS, separadas por vírgula |

> **Antes de deixar este backend acessível fora da sua máquina**, leia [`md-usotcc/proteger-dashboard.md`](../md-usotcc/proteger-dashboard.md) — sem `BEEIA_API_KEY` e sem colocar atrás de um proxy autenticado, qualquer pessoa pode bloquear/desbloquear IPs no seu firewall e gastar sua cota da API da Anthropic.

---

## Banco de dados

O arquivo `data/beeia.db` (SQLite) é criado automaticamente na primeira execução. Está no diretório `data/` que é gitignored.

Para inspecionar manualmente:

```bash
sqlite3 data/beeia.db

.tables
SELECT attack_type, COUNT(*) FROM attacks GROUP BY attack_type;
SELECT * FROM blocked_ips;
```
