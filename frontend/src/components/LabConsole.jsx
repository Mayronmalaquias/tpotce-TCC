import { useCallback, useEffect, useRef, useState } from 'react'
import { FlaskConical, Play, AlertCircle, RefreshCw, ArrowUpRight, ArrowDownLeft, Trash2 } from 'lucide-react'
import { authFetch } from '../lib/api'
import { hora, dataHora } from '../lib/tempo'

// Laboratório: dispara um preset contra a outra VM do BeeIA e acompanha a
// execução por SSE (GET /api/lab/runs/{id}/events, ver backend/lab.py).
// O botão envia {preset_id} e o console envia {command}: os dois passam pelo
// mesmo validador no backend, que só aceita o catálogo fixo.
// Tudo que vem do stream é renderizado como texto, nunca como HTML.

const PROMPT = 'beeia@lab:~$ '
const AJUDA = [
  'comandos:',
  '  open <run_id>       reabre uma execução (basta o começo do id)',
  '  runs                lista as execuções recentes',
  '  clear               limpa o console',
]
const MAX_RECONEXOES = 3

const curto = id => String(id ?? '').slice(0, 8)
const ipObservado = ip => !ip || /^(unknown|unknow|testclient)$/i.test(ip) ? 'IP indisponível' : ip

function linhaDoEvento(tipo, d) {
  const t = hora(d.ts)
  const sint = d.source === 'synthetic' ? '  [synthetic]' : ''
  const sonda = d.total > 1 ? ` (sonda ${d.probe}/${d.total})` : ''
  switch (tipo) {
    case 'queued':
      return { t, tom: 'dim', texto: `execução na fila · preset ${d.preset}` }
    case 'request_started':
      return { t, tom: sint ? 'alerta' : 'cmd', texto: `→ GET ${d.url}${sonda}${sint}` }
    case 'waiting':
      return { t, tom: 'alerta', texto: `  … aguardando resposta (${d.elapsed_s} s)${sint}` }
    case 'response_received':
      return { t, tom: d.status === 200 ? 'ok' : 'erro', texto: `← HTTP ${d.status} em ${d.round_trip_ms} ms` }
    case 'destination_observed':
      return { t, tom: 'ok', texto: `  origem observada pelo destino: ${ipObservado(d.observed_source_ip)} · ${d.server_ms} ms · request ${curto(d.request_id)}` }
    case 'probe_received':
      return { t, tom: 'alerta', texto: `◆ sonda ${d.probe} recebida · origem: ${ipObservado(d.observed_source_ip)} · request ${curto(d.request_id)}` }
    case 'attack_demo':
      return { t, tom: 'alerta', texto: `◆ ${d.titulo} · ${d.esperado}${sint}` }
    case 'error':
      return { t, tom: 'erro', texto: `✗ ${d.message}${sint}` }
    case 'completed': {
      const r = d.round_trip_ms
      return { t, tom: 'ok', texto: r
        ? `✓ concluída · ida e volta mín ${r.min} / mediana ${r.median} / máx ${r.max} ms · destino ${d.server_ms_median} ms`
        : '✓ concluída' }
    }
    case 'failed':
      return { t, tom: 'erro', texto: '✗ execução falhou' }
    default:
      return { t, tom: 'dim', texto: `${tipo} ${JSON.stringify(d)}` }
  }
}

// Lê um corpo text/event-stream: blocos separados por linha em branco.
async function* leSSE(res) {
  const leitor = res.body.getReader()
  const decod = new TextDecoder()
  let resto = ''
  for (;;) {
    const { value, done } = await leitor.read()
    if (done) return
    resto += decod.decode(value, { stream: true }).replace(/\r\n/g, '\n')
    const blocos = resto.split('\n\n')
    resto = blocos.pop()
    for (const bloco of blocos) {
      const ev = { id: null, event: 'message', data: '' }
      for (const linha of bloco.split('\n')) {
        if (linha.startsWith(':')) continue
        const i = linha.indexOf(':')
        const campo = i < 0 ? linha : linha.slice(0, i)
        const valor = i < 0 ? '' : linha.slice(i + 1).replace(/^ /, '')
        if (campo === 'id') ev.id = Number(valor)
        else if (campo === 'event') ev.event = valor
        else if (campo === 'data') ev.data += valor
      }
      if (ev.data) yield ev
    }
  }
}

export default function LabConsole() {
  const [info, setInfo] = useState(null)
  const [erroInfo, setErroInfo] = useState('')
  const [runs, setRuns] = useState([])
  const [linhas, setLinhas] = useState([{ tom: 'dim', texto: 'Laboratório BeeIA. Digite help para ver os comandos.' }])
  const [texto, setTexto] = useState('')
  const [simulation, setSimulation] = useState({ honeypot: 'cowrie', text: '' })
  const [ativo, setAtivo] = useState(null)       // run_id sendo acompanhado
  const [ocupado, setOcupado] = useState(false)
  const ctrlRef = useRef(null)
  const corpoRef = useRef(null)
  const historico = useRef([])
  const posHist = useRef(-1)

  const escreve = useCallback(novas => setLinhas(prev => [...prev, ...novas].slice(-500)), [])

  const carregaRuns = useCallback(async () => {
    try {
      const res = await authFetch('/api/lab/runs?limit=30')
      if (res.ok) setRuns(await res.json())
    } catch {}
  }, [])

  useEffect(() => {
    authFetch('/api/lab/presets')
      .then(async res => { if (!res.ok) throw new Error(res.statusText); setInfo(await res.json()) })
      .catch(() => setErroInfo('Não foi possível ler o catálogo do laboratório.'))
    carregaRuns()
    // Sondas vindas da outra VM aparecem aqui sem ninguém clicar.
    const t = setInterval(carregaRuns, 10_000)
    return () => { clearInterval(t); ctrlRef.current?.abort() }
  }, [carregaRuns])

  useEffect(() => {
    const el = corpoRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [linhas])

  const acompanha = useCallback(async runId => {
    ctrlRef.current?.abort()
    const ctrl = new AbortController()
    ctrlRef.current = ctrl
    setAtivo(runId)
    escreve([{ tom: 'dim', texto: `── execução ${runId} ──` }])
    let ultimo = 0
    let fim = false
    for (let tentativa = 0; !fim && tentativa <= MAX_RECONEXOES; tentativa++) {
      try {
        const res = await authFetch(`/api/lab/runs/${encodeURIComponent(runId)}/events`, {
          headers: { 'Last-Event-ID': String(ultimo) },
          signal: ctrl.signal,
        })
        if (!res.ok) {
          const body = await res.json().catch(() => ({}))
          escreve([{ tom: 'erro', texto: `✗ ${body.detail || res.statusText}` }])
          break
        }
        for await (const ev of leSSE(res)) {
          if (ev.event === 'end') { fim = true; break }
          if (ev.id != null && ev.id <= ultimo) continue   // nunca duplica na reconexão
          if (ev.id != null) ultimo = ev.id
          let dados = {}
          try { dados = JSON.parse(ev.data) } catch {}
          escreve([linhaDoEvento(ev.event, dados)])
        }
      } catch (e) {
        if (e.name === 'AbortError') return
      }
      if (!fim && tentativa < MAX_RECONEXOES) escreve([{ tom: 'dim', texto: `  conexão caiu, retomando do evento ${ultimo}...` }])
    }
    if (ctrlRef.current === ctrl) { ctrlRef.current = null; setAtivo(null) }
    carregaRuns()
  }, [escreve, carregaRuns])

  const dispara = useCallback(async (body, path = '/api/lab/runs') => {
    setOcupado(true)
    try {
      const res = await authFetch(path, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(body),
      })
      const dados = await res.json().catch(() => ({}))
      if (!res.ok) {
        const msg = res.status === 429 ? 'Muitas execuções seguidas. Espere alguns minutos.'
          : typeof dados.detail === 'string' ? dados.detail : 'Pedido recusado pelo servidor.'
        escreve([{ tom: 'erro', texto: `✗ ${msg}` }])
        return false
      }
      carregaRuns()
      acompanha(dados.run_id)
      return true
    } catch {
      escreve([{ tom: 'erro', texto: '✗ Falha de conexão com o servidor.' }])
      return false
    } finally {
      setOcupado(false)
    }
  }, [escreve, acompanha, carregaRuns])

  const executaComando = entrada => {
    const cmd = entrada.trim()
    if (!cmd) return
    historico.current = [cmd, ...historico.current.filter(c => c !== cmd)].slice(0, 30)
    posHist.current = -1
    escreve([{ tom: 'cmd', prompt: PROMPT, texto: cmd }])
    if (cmd === 'clear') { setLinhas([]); return }
    if (cmd === 'help') {
      const presets = info?.presets.map(p => `  ${p.comando} · ${p.titulo}`) ?? []
      escreve([...AJUDA, ...presets].map(texto => ({ tom: 'dim', texto })))
      return
    }
    if (cmd === 'runs') {
      escreve(runs.length ? runs.slice(0, 10).map(r => ({ tom: 'dim',
        texto: `  ${curto(r.run_id)}  ${r.direction === 'incoming' ? 'recebida ' : 'disparada'}  ${r.preset.padEnd(12)} ${r.status.padEnd(9)} ${dataHora(r.created_at)}` }))
        : [{ tom: 'dim', texto: '  nenhuma execução ainda' }])
      return
    }
    if (cmd.startsWith('open ')) {
      const pref = cmd.slice(5).trim()
      const achado = runs.find(r => r.run_id.startsWith(pref))
      if (!pref || !achado) escreve([{ tom: 'erro', texto: '✗ execução não encontrada (use runs para listar)' }])
      else acompanha(achado.run_id)
      return
    }
    // Qualquer outra coisa vai para o backend como está: ele é quem decide.
    dispara({ command: cmd })
  }

  const teclado = e => {
    if (e.key === 'ArrowUp' || e.key === 'ArrowDown') {
      const h = historico.current
      if (!h.length) return
      e.preventDefault()
      posHist.current = Math.max(-1, Math.min(h.length - 1, posHist.current + (e.key === 'ArrowUp' ? 1 : -1)))
      setTexto(posHist.current < 0 ? '' : h[posHist.current])
    }
  }

  const ocupadoOuAtivo = ocupado || Boolean(ativo)

  return (
    <div className="lab">
      <section className="lab-presets bg-surface-800 rounded-xl border border-surface-700">
        <div className="lab-cabeca"><FlaskConical size={16} className="text-cyan-400" /><h2>Presets</h2></div>
        {erroInfo && <div className="lab-aviso erro"><AlertCircle size={14} /> {erroInfo}</div>}
        {info && !info.pronto && (
          <div className="lab-aviso">
            <AlertCircle size={14} />
            <div><strong>Laboratório desabilitado nesta VM.</strong>{info.problemas.map(p => <p key={p}>{p}</p>)}</div>
          </div>
        )}
        {info?.destino && <div className="lab-destino">destino: <code>{info.destino}</code></div>}
        {info?.presets.map(p => (
          <article key={p.id} className="lab-preset">
            <div className="lab-preset-topo">
              <strong>{p.titulo}</strong>
              {(p.synthetic || !p.rede) && <span className="lab-tag">Sintético</span>}
            </div>
            <p><span>Mede</span>{p.mede}</p>
            <p><span>Esperado</span>{p.esperado}</p>
            <div className="lab-preset-rodape">
              <code>{p.comando}</code>
              <button className="primary-button" disabled={!info.pronto || ocupadoOuAtivo}
                onClick={() => { escreve([{ tom: 'cmd', prompt: PROMPT, texto: p.comando }]); dispara({ preset_id: p.id }) }}>
                <Play size={13} /> Executar
              </button>
            </div>
          </article>
        ))}
      </section>

      <div className="lab-coluna">
        <form className="lab-runs bg-surface-800 rounded-xl border border-surface-700 p-4 space-y-3"
          onSubmit={async e => {
            e.preventDefault()
            const submitted = simulation
            if (await dispara(submitted, '/api/lab/simulations')) {
              setSimulation(current => current === submitted ? { ...submitted, text: '' } : current)
            }
          }}>
          <h2>Terminal de simulação</h2>
          <label className="block">
            Honeypot simulado
            <select className="ml-2 bg-surface-900" value={simulation.honeypot}
              onChange={e => setSimulation({ ...simulation, honeypot: e.target.value })}>
              <option value="cowrie">Cowrie · sessão SSH</option>
              <option value="dionaea">Dionaea · conexões a serviços</option>
            </select>
          </label>
          <label className="block">
            {simulation.honeypot === 'cowrie' ? 'Digite as linhas da sessão SSH simulada.' :
              'Descreva as conexões simuladas, uma por linha.'}
            <textarea className="mt-2 block w-full rounded bg-surface-900 p-2 font-mono"
              rows={4} required maxLength={512} value={simulation.text}
              onChange={e => setSimulation({ ...simulation, text: e.target.value })} />
          </label>
          <p>O painel de destino exibirá o texto na aba Ataques. Use dados fictícios.</p>
          <button className="primary-button" disabled={!info?.pronto || ocupadoOuAtivo || !simulation.text.trim()}>
            Enviar simulação
          </button>
        </form>
        <div className="term-janela lab-term">
          <div className="term-barra">
            <span className="term-luzes" aria-hidden="true"><i /><i /><i /></span>
            <span className="term-titulo">{ativo ? `execução ${ativo}` : 'laboratório · console'}</span>
            <span className="term-acoes"><button onClick={() => setLinhas([])}><Trash2 size={13} /> limpar</button></span>
          </div>
          <div className="term-corpo" ref={corpoRef} aria-live="polite">
            {linhas.map((l, i) => (
              <div key={i} className={`term-linha ${l.tom}`}>
                {l.t && <span className="term-t">[{l.t}]</span>}
                {l.prompt && <span className="term-prompt">{l.prompt}</span>}
                <span className="term-texto">{l.texto}</span>
              </div>
            ))}
            {ativo && <div className="term-linha dim"><RefreshCw size={12} className="animate-spin" /> acompanhando...</div>}
          </div>
          <form className="lab-entrada" onSubmit={e => { e.preventDefault(); executaComando(texto); setTexto('') }}>
            <span className="term-prompt">{PROMPT}</span>
            <input aria-label="Comando do laboratório" value={texto} maxLength={64} spellCheck={false}
              autoComplete="off" placeholder="help" onChange={e => setTexto(e.target.value)} onKeyDown={teclado} />
          </form>
        </div>

        <section className="lab-runs bg-surface-800 rounded-xl border border-surface-700">
          <div className="lab-cabeca"><h2>Execuções recentes</h2><button onClick={carregaRuns}><RefreshCw size={13} /></button></div>
          {runs.length === 0 ? <p className="lab-vazio">Nenhuma execução ainda.</p> : (
            <ul>
              {runs.map(r => (
                <li key={r.run_id}>
                  <button onClick={() => acompanha(r.run_id)} className={r.run_id === ativo ? 'ativo' : ''}>
                    {r.direction === 'incoming'
                      ? <span className="lab-dir in" title="Recebida da outra VM"><ArrowDownLeft size={13} /> recebida</span>
                      : <span className="lab-dir out" title="Disparada desta VM"><ArrowUpRight size={13} /> disparada</span>}
                    <code>{curto(r.run_id)}</code>
                    <span>{r.preset}</span>
                    <span className={`lab-status ${r.status}`}>{r.status}</span>
                    <span className="lab-quando">{dataHora(r.created_at)}</span>
                  </button>
                </li>
              ))}
            </ul>
          )}
        </section>
      </div>
    </div>
  )
}
