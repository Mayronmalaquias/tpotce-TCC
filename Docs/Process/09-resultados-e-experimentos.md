# Processo 09 — Resultados e Experimentos

> Atualizado em 30/11/2026. Fonte principal: artigo final do TCC2 (`BeeIA_Artigo_TCC2_v9`, PDF), Seção 5. A parte do TCC1 (`Docs/TCC_SENDLER/Artigo_TCC1_ENGC_ENGT_CCO.pdf`) está no fim, como registro.

## 5.1 Desempenho dos classificadores

O treinamento inicial usou **2.000 sessões sintéticas** (1.600 de treino, 400 de teste). Sob validação cruzada, Random Forest e XGBoost atingiram F1-macro de **1,0000**, e a SVM, cerca de **0,85**. A diferença vinha da **falta de normalização** das features na SVM e foi corrigida com `StandardScaler`.

O Random Forest foi escolhido pelo menor custo de inferência e não errou nenhuma das 400 sessões de teste. Esse resultado perfeito reflete a separabilidade do dado sintético, não o desempenho esperado em tráfego real (Arp et al., 2022; Sommer e Paxson, 2010).

### Robustez com ambiguidade crescente

O gerador passou a injetar ambiguidade de 0 (dado original) a 1: sobreposição entre classes, sessões truncadas e erros de rotulagem. Os três modelos degradam juntos e, com ambiguidade 0,6, **empatam**:

| Modelo | F1-macro (30 execuções) |
|---|---|
| Random Forest | 0,9265 ± 0,0058 |
| SVM (normalizada) | 0,9281 ± 0,0056 |
| XGBoost | 0,9265 ± 0,0063 |

O Random Forest segue em produção por ser o mais leve. Fonte: `ml/experiments/results/report.md` (gerado por `ml/experiments/run_experiments.py`).

> O banner cita ainda um experimento com LSTM sobre a sequência crua de eventos (+1,3 ponto percentual, a um custo de treino muito maior). Esse experimento não aparece no artigo v9.

## 5.2 Validação do pipeline

Testes simulados com Hydra (brute force), Metasploit (command injection) e scripts de reconhecimento confirmaram **latência inferior a 2 segundos** da sessão ao dashboard.

> Não há scripts nem evidências desses testes versionados no repositório. Ver [10-limitacoes-e-trabalhos-futuros.md](10-limitacoes-e-trabalhos-futuros.md).

## 5.3 Relatório gerado pela LLM

Sumário executivo de um relatório real gerado pelo `claude-haiku-4-5`:

> *"Nos últimos sete dias, o sistema registrou 11.211 tentativas de ataque [...]. O histórico completo acumula 80.567 ataques de 11.574 IPs únicos, caracterizados predominantemente por força bruta contra serviços SSH/Telnet (85% dos ataques)."*

O relatório separa as recomendações para as redes de produção (restringir SSH e Telnet a VPN, limitar tentativas de login) das que valem para o honeypot, que funciona só como sensor. A revisão humana continua necessária: o texto trouxe termos sem tradução ("France", "campaña") e uma faixa de IPs ambígua.

## 5.4 Operação em ambiente real

**Primeiros 28,8 dias (06/09 a 04/10/2026):** nenhuma interrupção acima de 3 horas; 21.702 sessões de 5.280 IPs e 129 países (números do banner); 97,7% das sessões do Cowrie classificadas como força bruta.

**Até 12/11/2026:** **82.166 sessões** de **12.037 IPs** e **151 países**, sem nenhum dia sem registro; pico de 15.833 sessões do Cowrie em 28/10.

| Classe prevista | Sessões | % | Confiança média |
|---|---|---|---|
| ***Cowrie*** (70.534 sessões, 5.887 IPs) | | | |
| `brute_force` | 69.550 | 98,6 | 0,64 |
| `recon` | 953 | 1,4 | 0,72 |
| `malware_download` | 26 | < 0,1 | 0,63 |
| `command_injection` | 5 | < 0,1 | 0,30 |
| ***Dionaea*** (11.632 sessões, 6.624 IPs) | | | |
| `service_probe` | 11.161 | 96,0 | 0,89 |
| `credential_bruteforce` | 209 | 1,8 | 0,86 |
| `connection_flood` | 152 | 1,3 | 0,92 |
| `port_scan` | 64 | 0,6 | 0,78 |
| `malware_download` | 34 | 0,3 | 0,79 |
| `exploit_attempt` | 12 | 0,1 | 0,59 |

- No Cowrie, as sessões duram em média 12,6 s, com 0,1 comando por sessão. Houve 1.126 logins aceitos, mas só 37 usos de wget/curl, um download e nenhum reverse shell: predominam ataques automatizados de baixa sofisticação.
- Na amostra de avaliação, **56%** das 134 sessões do Cowrie só abrem e fecham a conexão, sem tentativa de login. Nenhuma classe do laboratório descreve isso, e o modelo rotula como força bruta.
- Geolocalização: França 33,3%, EUA 12,4%, Alemanha 10,8%.
- Só 25 sessões do Cowrie atingiram confiança de 0,95. Nenhum IP foi bloqueado, porque o bloqueio automático ficou desativado durante a coleta.

## 5.5 Diferença entre simulação e realidade

O modelo sintético do Dionaea, com F1-macro de **1,00** em laboratório, **colapsou** diante de 14 dias de tráfego real (112.364 eventos de 1.576 IPs, de 22/08 a 06/09/2026): 99,2% das sessões numa única classe, e duas classes nunca previstas. A causa: duas das features que definiam essas classes (`has_shellcode`, `has_download`) não aparecem na captura real.

Retreino com tráfego real, rotulado por regras em seis classes e usando só as 7 features que o backend extrai ao vivo:

| Modelo | F1-macro |
|---|---|
| Com todas as 7 features | **0,868** |
| Sem as features que definem os rótulos (contagem de logins e indicador de download) | **0,826** |

Mesmo sem ver a contagem de logins, o modelo reconhece a força bruta com **F1 de 0,955**, só pelo ritmo e volume das conexões: o comportamento tem sinal próprio, além da regra. `exploit_attempt` tem F1 de só 0,333.

## Avaliação com rótulos humanos

Amostra de **200 sessões**, sorteada do banco sem interseção com o treino, rotulada às cegas pelos dois autores (sem ver a previsão do modelo) na tela de rotulagem do painel. Procedimento em [`md-usotcc/coleta-e-avaliacao.md`](../../md-usotcc/coleta-e-avaliacao.md).

**Apurada em 01/12/2026, ainda não incorporada ao artigo.** Os dois revisores rotularam as 200 sessões. A apuração rodou na VM com `importar_rotulos.py` e `avaliar_amostra.py`, sobre uma cópia da planilha. Os resultados ficaram em `data/avaliacao/apuracao-20261201/` na VM (fora do git, porque têm IDs de sessão e IPs). Sessão em que os revisores discordam não vira gabarito e fica fora das métricas.

**Desenho da amostra:** não é proporcional. Cada classe prevista teve piso de 10 sessões (`amostra.json`). Por isso estas métricas não se estendem direto ao total coletado.

### Cowrie (134 sessões, modelo sintético)

**Concordância entre revisores:** 89,6%, **kappa de Cohen 0,82**. É alta, então o gabarito é confiável.

**Achado principal:** em **73 das 120 sessões com consenso (61%)**, os dois revisores marcaram `fora_da_taxonomia`. São sessões que abrem e fecham a conexão sem tentar login, e nenhuma classe do modelo as descreve. O modelo chamou **todas as 73 de `brute_force`**.

| Tratamento de `fora_da_taxonomia` | Sessões | Acurácia | F1-macro |
|---|---|---|---|
| Excluída do cálculo | 47 | 97,9% | 0,619 |
| Contada como classe real | 120 | 38,3% | 0,350 |

- Com a exclusão: `brute_force` tem F1 de 1,000 (n = 43), `recon` 0,857 (n = 3) e `command_injection` 0,000 (n = 1). As duas últimas têm suporte baixo demais para concluir algo.
- Contando como classe: a precisão de `brute_force` cai para **0,371**. Quase dois terços do que o modelo chama de força bruta não é força bruta.
- Em 93,4% das sessões com comportamentos marcados, a classe prevista está entre os comportamentos que os revisores viram.

### Dionaea (65 sessões, modelo retreinado com tráfego real)

**Concordância entre revisores:** 41,5%, **kappa de Cohen 0,29** (concordância fraca). Houve 38 discordâncias. A maioria é `fora_da_taxonomia` contra `service_probe`: o revisor 1 marcou 23 sessões como fora da taxonomia, e o revisor 2, só uma. Os dois usaram critérios diferentes, e **as métricas abaixo têm pouco valor até as discordâncias serem resolvidas em conjunto**.

| Sessões com consenso | Acurácia | F1-macro |
|---|---|---|
| 27 | 77,8% | 0,566 |

- `credential_bruteforce`: F1 de 0,947 (n = 10). `connection_flood`: 0,818 (n = 13). `service_probe`: 0,500 (n = 4).
- `exploit_attempt` e `malware_download` não tiveram nenhuma sessão com consenso.
- Em 79,6% das sessões com comportamentos marcados, a classe prevista está entre os comportamentos observados.

### Pendências

1. **Resolver as 52 discordâncias** (14 no Cowrie e 38 no Dionaea) com os dois revisores juntos, definindo antes o critério de `fora_da_taxonomia` no Dionaea. Depois, rodar a apuração de novo.
2. **Uma sessão da amostra do Dionaea veio do IP residencial da equipe.** Ela caiu numa discordância e não entrou nas métricas, mas esse IP precisa entrar em `excluded_ips.local.txt`.
3. **Cowrie:** os números confirmam a falta de uma classe para conexões sem login. Esse é o primeiro ajuste do retreino com tráfego real.

## Discussão — contribuições (Seção 6.1 do artigo v9)

1. Integração de Cowrie, Dionaea, ML e LLM em plataforma aberta.
2. Comparação de RF, SVM e XGBoost.
3. Gerador sintético que permitiu construir e validar o pipeline antes de haver dados reais (*cold start*), embora não substitua o treino com tráfego real.
4. LLM como camada de interpretação para gestores.
5. Medição da diferença entre o desempenho em dados sintéticos e em tráfego real.

---

## Registro: resultados do TCC1

O artigo do TCC1 relatava F1-macro de 1,0000 para RF e XGBoost e 0,8525 para a SVM, atribuindo a diferença à natureza das fronteiras de decisão. No TCC2 ficou demonstrado que a causa era a falta de normalização. A matriz de confusão do RF no teste sintético era diagonal (100 acertos em cada uma das 4 classes), e as features mais importantes eram `command_count` e `has_reverse_shell`.

O TCC1 também citava uma validação com Red Teaming e um relatório da LLM ilustrativo ("342 tentativas de intrusão..."). O Red Teaming não tem artefatos no repositório e não aparece no artigo v9. O relatório ilustrativo foi substituído pelo relatório real da Seção 5.3.

## Próximo processo

[10-limitacoes-e-trabalhos-futuros.md](10-limitacoes-e-trabalhos-futuros.md) — o que o artigo reconhece como limitação e o que ainda falta implementar no código.
