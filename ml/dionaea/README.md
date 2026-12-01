# ml/dionaea — Classificador de Ataques do Honeypot Dionaea

Modelo de Machine Learning específico para o honeypot **Dionaea** (captura de
malware via emulação de serviços vulneráveis: SMB, FTP, MSSQL, MQTT, TFTP,
HTTP...). Há dois modelos nesta pasta:

| Script | Dados | Features | Classes | Situação |
|---|---|---|---|---|
| `train_real.py` | Tráfego real rotulado por regras (22/08 a 06/09/2026) | 7 | 6 | **Em produção** (`dionaea_real_rf.joblib`) |
| `train.py` | Sintéticos (`generate_dionaea_logs.py`) | 10 | 4 | Histórico: colapsou no tráfego real |

> **Por que dois modelos.** O modelo sintético tinha F1-macro de 1,00 no
> laboratório, mas diante de 14 dias de tráfego real (112.364 eventos de 1.576
> IPs) atribuiu 99,2% das sessões a uma única classe, e duas classes nunca
> foram previstas: `has_shellcode` e `has_download` simplesmente não aparecem
> no `dionaea.json` real. Ver Seção 5.5 do artigo.

> Cada honeypot do projeto tem sua própria pasta dentro de `ml/` com modelo e
> features específicas para o tipo de tráfego que ele captura (ver
> [`ml/cowrie/README.md`](../cowrie/README.md)).

---

## Como usar

### 1. Instalar dependências

```bash
pip install -r requirements.txt
```

### 2. Treinar o modelo em produção (tráfego real)

```bash
python train_real.py
python train_real.py --dataset ../../data/captura_real/dionaea_real_labeled.csv
```

Lê as sessões reais rotuladas por `data_pipeline/label_dionaea_real.py` e usa
só as 7 features que o backend extrai do `dionaea.json` ao vivo, com
`class_weight="balanced"` (a classe `service_probe` concentra a maior parte do
tráfego). Salva `models/dionaea_real_rf.joblib`.

Resultado: **F1-macro 0,868**. Treinado de novo sem as features das quais os
rótulos derivam (contagem de logins e indicador de download), o F1-macro cai só
para **0,826**, e a força bruta segue reconhecida com F1 de 0,955 apenas pelo
ritmo e volume das conexões. `exploit_attempt` tem F1 de só 0,333: precisaria de
features de DCERPC.

### 3. Treinar o modelo sintético (histórico)

```bash
# Random Forest (padrão, recomendado)
python train.py

# XGBoost (requer: pip install xgboost)
python train.py --model xgboost

# Opções avançadas
python train.py --dataset ../../data/dataset/dionaea_training_features.csv --seed 42
```

O script executa automaticamente:
1. Carrega e valida o CSV de features
2. Split estratificado 80% treino / 20% teste
3. Validação cruzada 5-fold no conjunto de treino
4. Treino final + avaliação no conjunto de teste
5. Exibe matriz de confusão e importância das features
6. Salva o modelo em `models/`

### 4. Saída

```
models/
├── dionaea_real_rf.joblib     ← modelo real (carregado pelo backend)
├── dionaea_rf.joblib          ← modelo sintético
└── *_meta.json                ← métricas e metadados em JSON
```

---

## Classes do modelo real (em produção)

Regras de `label_dionaea_real.py`, em ordem de precedência:

| Classe | Critério |
|---|---|
| `malware_download` | Binário baixado pelo atacante |
| `exploit_attempt` | Requisição DCERPC (exploração de SMB/RPC) |
| `credential_bruteforce` | 5 ou mais tentativas de login |
| `port_scan` | 2 ou mais portas distintas |
| `connection_flood` | 100 ou mais conexões na sessão |
| `service_probe` | Demais sessões: conexões sem login |

Em produção (06/09 a 12/11/2026, 11.632 sessões): `service_probe` 96,0%,
`credential_bruteforce` 1,8%, `connection_flood` 1,3%, `port_scan` 0,6%,
`malware_download` 0,3%, `exploit_attempt` 0,1%.

## Features do modelo real (7)

```
connection_count     unique_protocols     avg_connection_interval_ms
unique_ports         session_duration_s   min_connection_interval_ms
login_attempt_count
```

## Classes do modelo sintético

| Classe | Descrição | Indicadores principais |
|---|---|---|
| `port_scan` | Varredura rápida de múltiplas portas/serviços, sem payload | Alto `connection_count`/`unique_ports`, `min_connection_interval_ms` baixo |
| `service_probe` | Poucas conexões, payload pequeno/benigno, sem exploit | `has_shellcode=0`, `payload_size_avg` baixo |
| `exploit_attempt` | Payload com assinatura de shellcode/exploit conhecido (ex.: SMB) | `has_shellcode=1` |
| `malware_download` | Download de binário capturado pelo honeypot | `has_download=1` |

---

## Features do modelo sintético (10)

```
connection_count            unique_protocols            has_shellcode
unique_ports                avg_connection_interval_ms   has_download
session_duration_s          min_connection_interval_ms   payload_size_avg
login_attempt_count
```

Todas numéricas. O modelo **não usa** IP de origem — a classificação é puramente comportamental, assim como no Cowrie.

---

## Parâmetros do Random Forest

Mesma configuração usada no Cowrie (ver [`ml/cowrie/README.md`](../cowrie/README.md)): `n_estimators=300`, `max_features="sqrt"`, `max_depth=None`, `min_samples_split=2`.

---

## Normalização de sessão (importante)

O Dionaea real trata cada conexão TCP/UDP como um objeto isolado — não existe
um conceito nativo de "sessão do atacante" como no Cowrie (que tem um shell
interativo contínuo). O BeeIA normaliza isso agrupando, sob um único
`session`, todas as conexões que um mesmo IP faz contra o Dionaea dentro de
uma janela curta. Em produção, o agrupamento é feito pelo `backend/log_watcher.py`
(janela por IP de origem) e espelhado em `data_pipeline/extract_dionaea_real.py`.
Uma falha nesse agrupamento atrasou a gravação no banco até 06/09/2026.

---

## Retreinamento com dados reais

Feito em setembro/2026:

```bash
cd data_pipeline
python extract_dionaea_real.py     # extrai as sessões do dionaea.json real
python label_dionaea_real.py       # rotula por regras (6 classes)
cd ../ml/dionaea && python train_real.py
```

A medição com rótulos humanos (rotulagem cega de 200 sessões) está em
[`md-usotcc/coleta-e-avaliacao.md`](../../md-usotcc/coleta-e-avaliacao.md).
