# Apresentação do TCC: Resultados, Discussões e Conclusões

Parte do Mayron. Tempo-alvo: **6 a 8 minutos**.
Números do artigo v9 (dados até 12/11/2026).

---

## 1. Operação em ambiente real (Seção 5.4)

**Fala:**

> O BeeIA está em produção na AWS desde 22 de agosto. Até 12 de novembro, o banco
> acumulou **82.166 sessões de ataque**, vindas de **12.037 endereços IP** e
> **151 países**, sem nenhum dia sem registro. Nos primeiros 28,8 dias, os
> honeypots não tiveram nenhuma interrupção acima de 3 horas.
>
> **85,8%** das sessões chegaram pelo Cowrie, que é SSH e Telnet, e **14,2%**
> pelo Dionaea. O pico foi em 28 de outubro, com **15.833 sessões** do Cowrie
> num único dia.
>
> Pela geolocalização, a França lidera com 33,3%, seguida dos EUA, com 12,4%, e
> da Alemanha, com 10,8%. Isso mostra onde estão os servidores usados no ataque,
> não a nacionalidade do atacante.

**Mostrar:** Tabela 3 e Gráfico 2.

---

## 2. O tráfego real é diferente do laboratório

**Fala:**

> O dado real é muito desbalanceado: **98,6%** das sessões do Cowrie foram
> classificadas como força bruta. Os ataques são automatizados e de baixa
> sofisticação. Em média, uma sessão dura 12,6 segundos e tem 0,1 comando.
> Foram 1.126 logins aceitos, mas só 37 usos de wget ou curl, um download e
> nenhum reverse shell.
>
> Um dado chamou atenção: na amostra de avaliação, **56%** das sessões do Cowrie
> só abrem e fecham a conexão, sem nenhuma tentativa de login. Nenhuma classe
> do laboratório descreve esse comportamento, então o modelo acaba chamando de
> força bruta.
>
> A confiança média da força bruta é de só **0,64**, porque o Cowrie ainda roda
> o modelo treinado com dados sintéticos.

---

## 3. A diferença entre simulação e realidade (Seção 5.5), o achado principal

**Fala:**

> Este é o resultado mais importante do trabalho. O modelo do Dionaea tinha
> F1-macro de **1,00** nos dados sintéticos. Diante de 14 dias de tráfego real,
> com 112 mil eventos de 1.576 IPs, ele **colapsou**: 99,2% das sessões caíram
> numa classe só, e duas classes nunca foram previstas.
>
> Medimos a causa: duas das características que definiam essas classes
> simplesmente não aparecem na captura real.
>
> Isso confirma o alerta de Sommer e Paxson e de Arp et al.: modelo que vai bem
> no laboratório falha na rede real.

---

## 4. O retreino funciona e o comportamento generaliza

**Fala:**

> Retreinamos o Dionaea com as sessões reais, rotuladas por regras, em seis
> classes. O F1-macro foi de **0,868**.
>
> Aí surge a objeção natural: se o rótulo vem de uma regra sobre as próprias
> características, o modelo pode só estar decorando a regra. Para testar isso,
> treinamos de novo **sem** as características que definem os rótulos, que são
> a contagem de logins e o indicador de download.
>
> O F1 caiu só para **0,826**. E a força bruta continuou sendo reconhecida com F1
> de **0,955** sem o modelo ver a contagem de logins, só pelo ritmo e pelo
> volume das conexões. Ou seja, o comportamento tem sinal próprio, além da regra.

> **Dica:** antecipar essa objeção antes da banca é o ponto mais forte da
> apresentação. Fale com calma.

---

## 5. O algoritmo é o que menos importa (Seção 5.1)

**Fala:**

> Comparamos Random Forest, SVM e XGBoost. Com a normalização da SVM corrigida,
> os três **empatam**, com F1-macro de 0,927 ± 0,006 em 30 execuções, e degradam
> juntos quando aumentamos a ambiguidade dos dados. Mantivemos o Random Forest
> por ser o mais leve.
>
> A lição é que o que define o resultado são os dados e as características, não
> a escolha do classificador.

**Mostrar:** Gráfico 1.

---

## 6. Relatório da LLM (Seção 5.3)

**Fala:**

> O Claude Haiku 4.5 gera relatórios a partir dos dados reais. Os relatórios
> foram coerentes e separaram as recomendações para a rede de produção, como
> restringir SSH e Telnet a VPN e limitar tentativas de login, das que valem
> para o honeypot, que funciona só como sensor.
>
> A revisão humana continua necessária: o texto trouxe termos sem tradução,
> como "France" e "campaña", e uma faixa de IPs ambígua.

---

## 7. Limitações (Seção 6.2)

Falar **antes** que a banca pergunte:

> - O Cowrie ainda usa o modelo sintético.
> - A apuração da rotulagem cega das 200 sessões ainda não entrou no artigo.
> - A classe de tentativa de exploração tem F1 de só 0,333, porque precisa de
>   características do DCERPC do Windows.
> - O ip-api.com limita a 45 requisições por minuto, o que pode deixar lacunas
>   na geolocalização.
> - O bloqueio automático de IP ficou desligado de propósito, porque bloquear o
>   atacante interromperia a própria coleta.

---

## 8. Conclusões

**Fala:**

> 1. **Os objetivos foram atingidos em ambiente real:** mais de dois meses de
>    operação contínua na AWS, 82 mil sessões classificadas e a plataforma no
>    ar em honeypot.mirondev.com.
> 2. **A principal lição:** um modelo perfeito em dado sintético não se sustenta
>    no tráfego real. O dado sintético resolve o início sem dados (*cold start*),
>    mas o modelo precisa ser retreinado com dado real.
> 3. **Um ataque real mistura vários comportamentos:** o invasor entra, investiga,
>    baixa e executa na mesma sessão. Por isso o próximo passo é permitir
>    **mais de um rótulo por sessão**.
> 4. **Próximo passo:** a IA, que hoje só gera relatórios, vai atuar na defesa de
>    servidores reais, com bloqueio de IPs maliciosos, regras de firewall e
>    endurecimento dos serviços mais visados.

---

## Perguntas prováveis da banca

| Pergunta | Resposta |
|---|---|
| **"Qual a acurácia do modelo em dados reais?"** | "Acurácia engana aqui: um classificador que chutasse sempre 'força bruta' teria cerca de 98% de acurácia e nenhuma utilidade. Por isso usamos F1-macro. O valor real medido é o do Dionaea retreinado: 0,868, e 0,826 sem os indicadores. A apuração cega das 200 sessões é a próxima etapa." |
| "O F1 de 1,0 não é suspeito?" | "É, e dizemos isso no artigo: ele mede a separabilidade do gerador sintético, não o desempenho real. Foi justamente o que motivou a Seção 5.5." |
| "Os rótulos por regra não são circulares?" | Explicar o experimento sem os indicadores (0,868 → 0,826, força bruta com F1 de 0,955). |
| "Por que a França lidera?" | É a geolocalização do IP de origem: provavelmente VPS e servidores comprometidos, não a origem real do atacante. |
| "As 5 sessões de command_injection são reais?" | Provavelmente não: a confiança média é 0,30 e não houve nenhum reverse shell. É sintoma do modelo sintético no Cowrie. |
| "Por que não ligaram o bloqueio automático?" | Bloquear interromperia a coleta de dados, que era o objetivo nesta etapa. |
| "Por que Random Forest, se empatou?" | É o mais leve na inferência, e a instância é uma t3.micro com 1 GiB de RAM. |
| "Como garantiram a rotulagem cega?" | A tela de rotulagem não mostra a previsão do modelo. As previsões ficam separadas e só se encontram com os rótulos na apuração, o que evita o viés de ancoragem. |

---

## Cuidado: diferenças entre artigo e banner

1. **Números diferentes:** o banner mostra **21.702 sessões, 5.280 IPs e 129
   países** (06/09 a 04/10). O artigo mostra **82.166, 12.037 e 151** (até
   12/11). Se perguntarem, o banner cobre os primeiros 28,8 dias e o artigo vai
   até 12/11.
2. **Resumo × abstract:** o resumo diz "85,8% **contra SSH e Telnet**" e o
   abstract diz "85% **brute force** against SSH and Telnet". O correto é 85,8%
   das sessões no Cowrie (SSH/Telnet).
3. **LSTM e Transformer:** aparecem só no banner, que diz que o LSTM rende +1,3
   ponto percentual a um custo de treino muito maior. O artigo não fala deles.
4. **Rotulagem cega:** o artigo diz "concluída, apuração não incorporada" e o
   banner diz "em andamento". **Combinar com o Caio uma resposta única.**
5. **HeatMap:** a Seção 4.4 do artigo lista um componente HeatMap (mapa de calor
   por janela temporal e categoria), mas **ele não existe no código**. O painel
   tem o mapa geográfico com círculos por IP. Se perguntarem, falar do mapa
   geográfico e não prometer o HeatMap.
6. **Funções do painel que o artigo não descreve:** chat "Pergunte à IA",
   Central de ataques com filtros e log da sessão em terminal, todos de
   novembro/2026. Se mostrar o painel ao vivo, apresentar como evolução
   posterior ao texto final.

---

## Checklist antes de apresentar

- [ ] Ensaiar a fala inteira cronometrando (6 a 8 min)
- [ ] Combinar com o Caio a passagem da parte dele para a minha
- [ ] Combinar a resposta sobre a rotulagem cega
- [ ] Ter o dashboard aberto (`https://honeypot.mirondev.com:64298/`) e logado caso queiram ver ao vivo
- [ ] Decorar os números principais: **82.166 / 12.037 / 151 / 98,6% / 1,00 → colapso / 0,868 → 0,826 / 0,955 / 0,927**
