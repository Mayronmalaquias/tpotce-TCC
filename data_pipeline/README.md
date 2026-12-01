# data_pipeline — Geração e Processamento de Dados

Este módulo é responsável por criar os datasets de treinamento dos modelos de ML — um por honeypot.
Funciona com **dados sintéticos** (para treino inicial) e com **logs reais** do Cowrie/Dionaea (para retreinamento).

---

## Arquivos

### Cowrie (SSH/Telnet)

| Arquivo | O que faz |
|---|---|
| `generate_logs.py` | Gera sessões de ataque sintéticas no formato exato do Cowrie (JSONL) |
| `extract_features.py` | Lê um arquivo JSONL, agrupa por sessão e extrai 13 features numéricas |
| `build_dataset.py` | Orquestra os dois passos acima em um único comando |

### Dionaea (SMB/FTP/MSSQL/MQTT/...)

| Arquivo | O que faz |
|---|---|
| `generate_dionaea_logs.py` | Gera sessões sintéticas no formato normalizado do Dionaea (JSONL) — ver nota sobre agrupamento de sessão no próprio arquivo |
| `extract_dionaea_features.py` | Lê um arquivo JSONL, agrupa por sessão e extrai 10 features numéricas |
| `build_dionaea_dataset.py` | Orquestra os dois passos acima em um único comando |

```bash
cd data_pipeline
python build_dionaea_dataset.py            # 500 sessões por classe (padrão)
```

Saída em `../data/dataset/`: `dionaea_logs.jsonl`, `dionaea_session_labels.csv`, `dionaea_training_features.csv`. Detalhes das 10 features e das 4 classes em [`ml/dionaea/README.md`](../ml/dionaea/README.md).

### Dionaea com tráfego real (modelo em produção)

| Arquivo | O que faz |
|---|---|
| `extract_dionaea_real.py` | Extrai as 7 features das capturas reais. Existe separado de `extract_dionaea_features.py` porque o schema real do Dionaea não tem nada a ver com o do gerador sintético. |
| `label_dionaea_real.py` | Rotula as sessões reais por regras derivadas das distribuições observadas (6 classes) e separa uma amostra para validação manual. |

O treino com esses dados é `ml/dionaea/train_real.py`.

### Coleta real e avaliação

| Arquivo | O que faz |
|---|---|
| `relatorio_coleta.py` | Fecha um período de coleta com números verificáveis (sessões, IPs, países, classes). |
| `grafico_coleta.py` | Gráfico de sessões por dia e honeypot a partir do JSON do `relatorio_coleta.py`. |
| `exclusions.py` | Lista as sessões que são tráfego nosso (testes), para tirá-las da avaliação sem alterar o banco. |
| `correlacionar_amostra.py` | Confere se cada sessão do banco tem lastro no log bruto do honeypot. |
| `amostra_avaliacao.py` | Sorteia a amostra de avaliação e gera a planilha de revisão **cega** (`revisao_cega.csv`, sem a previsão) e `previsoes.csv` separada. |
| `exportar_evidencias_revisao.py` | Extrai do log bruto os eventos de cada sessão da amostra, para o revisor decidir com o log em mãos. |
| `importar_rotulos.py` | Preenche `revisao_cega.csv` com os rótulos gravados pela tela de rotulagem. |
| `avaliar_amostra.py` | Apura matriz de confusão, precisão, recall, F1 por classe, macro-F1 e concordância entre revisores. Recusa produzir número sem rótulo humano. |

Testes: `test_avaliacao.py`, `test_exclusions.py`, `test_importar_rotulos.py`. Fluxo completo em [`md-usotcc/coleta-e-avaliacao.md`](../md-usotcc/coleta-e-avaliacao.md).

> Os geradores e extratores usam apenas Python stdlib (`json`, `re`, `csv`, `datetime`, `statistics`). Os scripts de coleta e avaliação podem usar bibliotecas de análise (ver os imports de cada um).

---

## Como usar

### Geração completa (sintético)

```bash
python build_dataset.py                    # 500 sessões por classe (padrão)
python build_dataset.py --sessions 1000   # mais dados
python build_dataset.py --sessions 200 --seed 7  # seed diferente
```

**Saída em `../data/dataset/`:**

```
data/dataset/
├── cowrie_logs.jsonl        ← eventos brutos (formato idêntico ao Cowrie real)
├── session_labels.csv       ← session_id,label
└── training_features.csv    ← 13 features + label, pronto para ml/cowrie/train.py
```

### Extraindo features de logs reais

O `extract_features.py` funciona com qualquer arquivo JSONL do Cowrie — inclusive os logs reais em `data/cowrie/log/cowrie.json`:

```bash
python extract_features.py
# por padrão lê: ../data/dataset/cowrie_logs.jsonl
# por padrão salva: ../data/dataset/training_features.csv
```

Para apontar para logs reais:

```python
# dentro de extract_features.py ou via importação
extract_features(
    logs_path="../data/cowrie/log/cowrie.json",
    output_path="../data/dataset/real_features.csv",
    labels_path=None,   # sem labels → coluna 'label' não será adicionada
)
```

---

## Classes de ataque geradas

| Classe | Comportamento simulado |
|---|---|
| `brute_force` | 60–300 tentativas de login rápidas (< 600ms entre elas), sem acesso ao shell |
| `command_injection` | Poucos erros de login, acesso bem-sucedido, depois reverse shell |
| `recon` | Login bem-sucedido, enumeração passiva do sistema (uname, ps, cat /etc/passwd…) |
| `malware_download` | Login bem-sucedido, wget/curl para baixar e executar payload |

---

## Features extraídas por sessão

| Feature | Tipo | O que captura |
|---|---|---|
| `login_attempt_count` | int | Volume total de tentativas de login (falhas) |
| `login_success` | 0/1 | Houve login bem-sucedido? |
| `unique_usernames` | int | Variedade de usuários tentados |
| `unique_passwords` | int | Variedade de senhas tentadas |
| `session_duration_s` | float | Duração total da sessão em segundos |
| `command_count` | int | Quantidade de comandos executados no shell |
| `avg_login_interval_ms` | float | Intervalo médio entre tentativas de login |
| `min_login_interval_ms` | float | Intervalo mínimo (< 100ms indica script automatizado) |
| `has_wget_curl` | 0/1 | Algum comando contém `wget` ou `curl`? |
| `has_reverse_shell` | 0/1 | Padrão de reverse shell detectado? (`/dev/tcp/`, `nc -e`…) |
| `has_recon_commands` | 0/1 | Comandos de enumeração detectados? |
| `has_file_download` | 0/1 | Evento `cowrie.session.file_download` presente? |
| `command_rate_per_min` | float | Taxa de comandos por minuto na sessão |

---

## Formato do JSONL gerado

Cada linha é um evento no formato nativo do Cowrie:

```json
{"eventid": "cowrie.session.connect", "session": "abc123", "timestamp": "2025-01-01T00:00:00.000Z", "src_ip": "1.2.3.4", "src_port": 54321, "dst_port": 22, "sensor": "cowrie"}
{"eventid": "cowrie.login.failed",    "session": "abc123", "timestamp": "2025-01-01T00:00:00.200Z", "src_ip": "1.2.3.4", "username": "root", "password": "123456", "sensor": "cowrie"}
{"eventid": "cowrie.session.closed",  "session": "abc123", "timestamp": "2025-01-01T00:01:40.000Z", "src_ip": "1.2.3.4", "duration": 100.0, "sensor": "cowrie"}
```

Este formato é **idêntico** ao que o Cowrie real produz — o mesmo pipeline funciona nos dois casos.
