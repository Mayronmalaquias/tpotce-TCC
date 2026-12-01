# Laboratório — diagnóstico entre as duas VMs

A aba **Laboratório** do painel dispara uma sonda da VM em que você está contra a
outra VM do BeeIA. O console mostra o que saiu daqui e o que o destino respondeu,
incluindo **o IP que o destino observou**. As duas VMs rodam o mesmo código
([`backend/lab.py`](../backend/lab.py)) e gravam a execução com o mesmo `run_id`.
No painel da VM que disparou ela aparece como **disparada**, e no painel da outra
como **recebida**.

```
VM A · painel ── POST /api/lab/runs ──► VM A · backend ── worker
                                                          │  GET https://B:64298/__lab/health
                                                          │  assinado (HMAC + timestamp + run_id)
                                                          ▼
                                          VM B · nginx → backend: grava a sonda,
                                          devolve IP observado (resposta assinada)
VM A · painel ◄── SSE /api/lab/runs/{id}/events ── eventos gravados em data/lab.db
```

## Presets

| Comando | O que faz | O que aparece no console |
|---|---|---|
| `run health` | 1 sonda assinada | HTTP, tempo de ida e volta, IP observado pelo destino, `request_id` |
| `run latency` | 5 sondas, 200 ms entre elas | mín/mediana/máx de ida e volta e mediana do tempo no destino |
| `run demo-timeout` | nada na rede | a sequência de um timeout, marcada `[synthetic]` |
| `run demo-brute-force` | envia à outra VM a demonstração de falhas repetidas de login | aviso sintético de força bruta |
| `run demo-port-scan` | envia à outra VM a demonstração de atividade em portas diferentes | aviso sintético de descoberta de serviços |
| `run demo-command` | envia à outra VM a demonstração de atividade suspeita após login | aviso sintético de comandos suspeitos |
| `run demo-hydra` | demonstra falhas de autenticação SSH em sequência | exemplo sintético de força bruta |
| `run demo-metasploit` | demonstra uma entrada sinalizada como tentativa de injeção | exemplo sintético de injeção de comando |

As demonstrações remotas usam a sonda assinada já existente. Na outra VM,
abra **Laboratório → Execuções recentes** e selecione a execução marcada
**recebida**. O alerta fica no banco do laboratório. Atualize as duas VMs
para que ambas reconheçam os novos cenários.

Os dois presets aparecem em **Ataques → Simulações recebidas**, com descrição
e log fictício. O TCC1 relata experimentos com Hydra e Metasploit. O repositório
não contém os scripts ou evidências para verificar esse relato.
[Registro dos experimentos](../Docs/Process/09-resultados-e-experimentos.md).

### Terminal de simulação

Em **Laboratório → Terminal de simulação**, selecione **Cowrie** para escrever
uma sessão SSH fictícia ou **Dionaea** para descrever conexões fictícias a
serviços. Envie até 512 caracteres de texto. Na outra VM, abra **Ataques →
Simulações recebidas** e expanda a sessão identificada como **Simulação**.
O painel mostra o texto, a explicação do cenário e o IP observado na entrega.
As linhas são exibidas como texto e os registros ficam em `data/lab.db`.

O console também aceita `help`, `runs`, `open <run_id>` e `clear`. Esses comandos rodam no
navegador. O backend só aceita os `run ...` acima, com o texto exato. Também aceita
o `preset_id` enviado pelos botões. Campos extras, argumentos e comandos desconhecidos
recebem 422. Destino, caminho, volume e timeout (3 s) vêm do `.env` e do código,
nunca da requisição.

## Segurança

- **Desligado por padrão.** A aba só funciona com `LAB_ENABLED=true`, um
  `LAB_SHARED_SECRET` de 32 caracteres ou mais e `LAB_PEER_URL` preenchidos.
- **Painel:** as rotas `/api/lab/*` exigem a mesma API key das demais. Uma execução por vez,
  20 a cada 10 minutos por IP.
- **Sonda:** `/__lab/health` não usa API key. Ela é autenticada por HMAC-SHA256
  sobre o método, o caminho, o `run_id`, o número da sonda e o timestamp. Aceita
  no máximo 30 s de diferença de relógio, e cada `(run_id, sonda)` vale uma vez só.
  Sem isso, qualquer pessoa conseguiria gravar sondas falsas na VM.
- **Resposta:** a resposta também é assinada. Se alguém interceptar e mudar o IP
  observado, o console descarta a resposta. Por isso o certificado autoassinado
  (`LAB_PEER_CA=off`) não abre brecha enquanto não houver domínio.
- **IP observado:** o nginx **sobrescreve** `X-Forwarded-For` com `$remote_addr` só nessa rota.
  Assim, um cabeçalho forjado por quem chama não vira o IP exibido.
- **Dados separados:** tudo fica em `data/lab.db`. Nada entra no `beeia.db`, na
  coleta real ou na amostra de avaliação.

## Implantação (nas duas VMs)

1. **Atualize o código** (`git pull`) e rebuilde o frontend (`cd frontend && npm run build`).
2. **Gere um segredo uma vez só** e use o mesmo valor nas duas VMs:
   ```bash
   python3 -c "import secrets; print(secrets.token_urlsafe(32))"
   ```
3. **Preencha o `.env` de cada VM.** O `LAB_PEER_URL` é sempre o IP da **outra** VM:
   ```
   LAB_ENABLED=true
   LAB_SHARED_SECRET=<o mesmo nas duas>
   LAB_PEER_URL=https://<IP-público-da-outra-VM>:64298
   LAB_PEER_CA=off
   ```
4. **Libere a porta 64298 para a outra VM.** Na AWS, adicione ao grupo de segurança a regra
   TCP 64298 com origem `<IP-público-da-outra-VM>/32`. A regra atual libera só o seu IP.
5. **Confira os relógios** (`timedatectl`, que deve mostrar `System clock synchronized: yes`).
   Com mais de 30 s de diferença, a sonda recebe 401.
6. **Reinicie o backend e o nginx:**
   ```bash
   sudo systemctl restart beeia-backend
   docker restart nginx
   ```
7. **Confira a integridade.** O monitor cobre os arquivos do sistema, não o código do
   app em `~/beeia`. No deploy de 01/12/2026 o `check` deu `unchanged`, sem renovar a
   referência. Se ele acusar outra coisa, siga o procedimento de
   [segurança do host](seguranca-host.md):
   ```bash
   sudo python3 /opt/beeia-security/host_integrity.py check
   ```

## Verificação

Em cada VM, na aba Laboratório:

1. O painel lateral mostra `destino: https://<outra-VM>:64298` sem aviso amarelo.
2. `run health` termina em `✓ concluída`, e a linha `destino viu a origem ...` mostra o
   **IP público desta VM**. Se houver NAT, aparece o IP de saída do NAT.
3. Na outra VM, a mesma execução aparece como **recebida** na lista, e o journal tem a
   linha correspondente:
   ```bash
   journalctl -u beeia-backend | grep "sonda recebida run=<run_id>"
   ```

| Erro no console | Causa provável |
|---|---|
| `sem conexão com o destino` | Grupo de segurança sem a regra do passo 4, ou `LAB_PEER_URL` errado |
| `HTTP 404: laboratório desligado na outra VM` | `LAB_ENABLED` ou segredo ausente lá |
| `HTTP 401: Assinatura inválida` | Segredos diferentes nas duas VMs |
| `HTTP 401: Relógios ... fora de sincronia` | NTP parado numa das VMs |
| `falha de TLS` | `LAB_PEER_CA` vazio com certificado autoassinado: use `off` |

## Teste numa máquina só

Aponte `LAB_PEER_URL` para a própria VM, por exemplo `http://127.0.0.1:8000`. A sonda volta para
o mesmo backend e aparece como `◆ sonda recebida` dentro da própria execução. Os
testes automatizados usam esse modo:

```bash
python backend/tests/test_lab.py
```

## O que fica para depois

- **Papéis de usuário.** Hoje o login é único: quem entra no painel pode disparar. O
  `operator_ip` de cada execução fica gravado, mas não há identidade por pessoa.
- **Domínio:** com um domínio e certificado Let's Encrypt, deixe `LAB_PEER_CA` vazio para
  ativar também a verificação TLS.
