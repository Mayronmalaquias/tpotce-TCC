# Processo 10 — Limitações e Trabalhos Futuros

> Atualizado em 30/11/2026, com base no artigo final do TCC2 (`BeeIA_Artigo_TCC2_v9`, PDF) e no código do repositório.

Este documento cruza as **limitações reconhecidas pelo artigo** (Seção 6.2) com as **lacunas reais entre o artigo e o código**, e lista os trabalhos futuros (Seção 6.3).

## Limitações reconhecidas no artigo (Seção 6.2)

- **Treinamento inicial só com dados sintéticos.** A Seção 5.5 mostrou o custo disso: o modelo sintético do Dionaea colapsou no tráfego real. O Dionaea já foi retreinado; o **Cowrie ainda usa o modelo sintético**.
- **Rotulagem cega concluída e apurada em 01/12/2026, mas ainda fora do artigo.** Cowrie com kappa de 0,82 e 61% das sessões fora da taxonomia. Dionaea com kappa de só 0,29: as discordâncias precisam ser resolvidas antes de usar os números. Ver [09](09-resultados-e-experimentos.md#avaliação-com-rótulos-humanos).
- **`exploit_attempt` com F1 de só 0,333**, porque exige features das chamadas de procedimento remoto do Windows (DCERPC).
- **Dependência do ip-api.com**: limite de 45 req/min, podendo gerar lacunas geográficas em alta volumetria.
- **Bloqueio automático desativado de propósito** durante a coleta, porque bloquear os atacantes interromperia a captura.

## Lacunas entre o artigo e o código

| Item | No artigo v9? | No código? | Observação |
|---|---|---|---|
| Honeypots Cowrie e Dionaea | ✅ | ✅ | |
| Comparação RF/SVM/XGBoost | ✅ | ✅ | `ml/*/train.py`, `ml/experiments/` |
| Modelo do Dionaea com tráfego real (7 features) | ✅ | ✅ | `ml/dionaea/train_real.py` |
| Módulo LLM de relatórios | ✅ | ✅ | `backend/llm.py` |
| Tela de rotulagem cega | ✅ | ✅ | `Rotulagem.jsx`, `backend/rotulagem.py` |
| Classificação em tempo real + auto-bloqueio | ✅ | ✅ | Auto-bloqueio desativado na coleta |
| Componente `HeatMap.jsx` (mapa de calor por janela temporal e categoria) | ✅ (Seção 4.4) | ✅ | Implementado em 01/12/2026: `HeatMap.jsx` no painel Visão geral e `GET /api/attacks/heatmap` |
| Testes com Hydra/Metasploit (latência < 2 s) | ✅ (Seção 5.2) | ❌ | Nenhum script ou evidência versionada |
| Chat "Pergunte à IA" | ❌ | ✅ | Adicionado em novembro/2026, depois do texto final |
| Central de ataques com filtros no histórico inteiro | ❌ | ✅ | Idem |
| Log bruto da sessão em formato de terminal | ❌ | ✅ | Idem |
| LSTM sobre a sequência de eventos | Só no banner | Verificar | O banner cita +1,3 p.p.; o artigo v9 não menciona |

> Na apresentação, se o painel for mostrado ao vivo, a banca vai ver o chat, a Central de ataques e o terminal, que o artigo não descreve. Vale apresentá-los como evolução posterior ao texto final.

## Pendências de curto prazo

1. ~~**Apurar a rotulagem cega**~~: feito em 01/12/2026. Falta resolver as 52 discordâncias entre os revisores e incorporar as métricas ao texto.
2. **Retreinar o Cowrie com tráfego real**, incluindo uma classe para as sessões que só abrem e fecham a conexão (56% da amostra).
3. **Features de DCERPC** para melhorar `exploit_attempt`.
4. ~~**`HeatMap.jsx`**~~: implementado em 01/12/2026.
5. **Harness reproduzível** para os testes de latência com Hydra/Metasploit.

## Trabalhos futuros (Seção 6.3 do artigo v9)

- (a) Novos honeypots, como o **Elasticpot** (mesmo padrão do Dionaea: pasta `ml/elasticpot/`, watcher próprio, extensão da tabela `attacks`).
- (b) **Active learning** com dados reais.
- (c) Exportação de IoCs em **STIX/TAXII** para o **MISP**.
- (d) Mapeamento das classes para técnicas do **MITRE ATT&CK**.
- (e) **Mais de um rótulo por sessão** — a tela de rotulagem já registra todos os comportamentos observados.
- (f) **Camada física**: servidor dedicado e alerta sonoro e luminoso dos ataques.
- (g) **IA atuando na defesa de servidores reais**: bloqueio de IPs maliciosos, novas regras de firewall e endurecimento dos serviços mais visados, a partir dos ataques capturados.

## Histórico

No TCC1, as lacunas eram Dionaea, LLM, HeatMap e Red Teaming. Dionaea e LLM foram implementados em 28–29/07/2026; a configuração best-effort do Dionaea foi validada no deploy real (22/08/2026) e o agrupamento de sessões corrigido em 06/09/2026. O Red Teaming saiu do artigo. TimescaleDB, citado como trabalho futuro no TCC1, não está no artigo v9.

## Próximo processo

[11-cronograma-e-status.md](11-cronograma-e-status.md) — linha do tempo e status atual.
