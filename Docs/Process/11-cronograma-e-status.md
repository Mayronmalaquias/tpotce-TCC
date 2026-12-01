# Processo 11 — Cronograma e Status

> Atualizado em 30/11/2026.

## Situação atual

| Etapa | Status |
|---|---|
| Artigo final (TCC2) | ✅ `BeeIA_Artigo_TCC2_v9` (PDF), dados até 12/11/2026 |
| Banner | ✅ `BeeIA_Banner_80x120-v1` (PDF), dados de 06/09 a 04/10/2026 |
| Apresentação | 📅 01/12/2026 — roteiro de Resultados e Conclusões em [`md-usotcc/apresentacao-resultados-conclusoes.md`](../../md-usotcc/apresentacao-resultados-conclusoes.md) |
| Sistema em produção | ✅ Na AWS desde 22/08/2026, gravando no banco desde 06/09/2026 |
| Modelo do Dionaea com tráfego real | ✅ Retreinado em 10/09/2026 (F1-macro 0,868) |
| Modelo do Cowrie com tráfego real | ⏳ Pendente — ainda usa o modelo sintético |
| Rotulagem cega (200 sessões, 2 revisores) | ✅ Feita na tela de rotulagem do painel |
| Apuração das métricas da rotulagem cega | ⏳ Ainda não incorporada ao artigo |

## Linha do tempo

| Data | Marco |
|---|---|
| 28–29/07/2026 | Módulo LLM e honeypot Dionaea integrados |
| 22/08/2026 | Implantação na AWS (EC2 t3.micro); honeypots capturando |
| 22/08 a 06/09/2026 | 14 dias de captura do Dionaea usados no retreino (112.364 eventos, 1.576 IPs) |
| 06/09/2026 | Corrigido o agrupamento de sessões do Dionaea; eventos passam a ser gravados no banco |
| 05–06/09/2026 | Experimentos de ambiguidade e comparação de algoritmos (`ml/experiments/`) |
| 10/09/2026 | Modelo do Dionaea retreinado com tráfego real; período fechado para sortear a amostra de avaliação |
| 02/10/2026 | Tela de rotulagem cega no painel; atualização ao orientador |
| 04/10/2026 | Fim dos primeiros 28,8 dias de coleta (base do banner) |
| 06/10/2026 | Relatório com IA ativado em produção |
| 12/11/2026 | Corte dos dados do artigo v9: 82.166 sessões, 12.037 IPs, 151 países |
| 26/11/2026 | Chat "Pergunte à IA", Central de ataques com filtros e log da sessão em terminal; certificado renovado e Dionaea reiniciado |
| 01/12/2026 | Apresentação |

## Cronograma original (TCC1, 2026/1)

Mantido como registro; as datas foram substituídas pelo calendário do TCC2.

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

## Publicação em produção (2026-08-22)

Deploy real numa instância AWS EC2 (`t3.micro`, free tier) validado de ponta a ponta: 4 containers Docker (Cowrie, Dionaea, nginx, tpotinit) + backend BeeIA como serviço systemd, dashboard protegido por login e TLS via nginx, sessão de ataque real testada via SSH e classificada corretamente no dashboard em tempo real. Detalhes em [13-deploy-publicacao-aws.md](13-deploy-publicacao-aws.md) e [`md-usotcc/publicar-aws.md`](../../md-usotcc/publicar-aws.md). Incidentes e reinícios desde então estão registrados em [`md-usotcc/contencao-e-alertas.md`](../../md-usotcc/contencao-e-alertas.md).

## Equipe

| Papel | Nome | E-mail |
|---|---|---|
| Autor (Engenharia da Computação) | Mayron Malaquias Oliveira | mayron.oliveira@iesb.edu.br |
| Autor (Ciência da Computação) | Caio Silveira Guimarães Souza | caio.silveira@iesb.edu.br |
| Orientador | Prof. Pablo Coelho Ferreira, M.Sc. | pablo.ferreira@iesb.edu.br |

## Como manter este documento atualizado

Ao concluir uma etapa, atualizar a tabela "Situação atual" e a linha do tempo, e manter o `README.md` e o `PROJECT_CONTEXT.md` da raiz coerentes com ela.
