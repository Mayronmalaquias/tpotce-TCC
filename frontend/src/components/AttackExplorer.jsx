import { useEffect, useMemo, useRef, useState } from 'react'
import { Search, SlidersHorizontal, X, ChevronLeft, ChevronRight, ArrowUp, ArrowDown, ShieldOff, ShieldCheck, RefreshCw, AlertCircle, SquareTerminal } from 'lucide-react'
import { authFetch } from '../lib/api'
import { Badge, HoneypotBadge, ConfBar, TYPE_LABELS } from './AttackFeed'
import SessionTerminal from './SessionTerminal'
import { dataHora, deBrasilia, FUSO_ROTULO } from '../lib/tempo'

// Busca com filtros no servidor (/api/attacks/search): vale para o histórico
// inteiro, e não só para as sessões já carregadas no painel.

const PAGINA = 50

// Intervalo mínimo entre buscas disparadas por alertas do WebSocket: o primeiro
// alerta atualiza na hora; num flood, a tabela atualiza no máximo a cada 5 s,
// em vez de uma consulta pesada por sessão (e sem estourar o limite de 60/min).
const INTERVALO_AO_VIVO_MS = 5_000

const PERIODOS = [
  ['all', 'Todo o histórico'], ['1', 'Última hora'], ['24', 'Últimas 24 h'],
  ['168', 'Últimos 7 dias'], ['720', 'Últimos 30 dias'], ['custom', 'Intervalo...'],
]

// Campos numéricos: [chave da API, rótulo, passo]. Confiança vai em % na tela.
const NUMERICOS = [
  ['min_ip_sessions', 'Sessões do IP, mín.', 1],
  ['max_ip_sessions', 'Sessões do IP, máx.', 1],
  ['min_confidence', 'Confiança mín. (%)', 1],
  ['max_confidence', 'Confiança máx. (%)', 1],
  ['min_login_attempts', 'Tentativas de login, mín.', 1],
  ['min_command_count', 'Comandos, mín.', 1],
  ['min_connection_count', 'Conexões, mín.', 1],
  ['min_unique_ports', 'Portas distintas, mín.', 1],
  ['min_duration_s', 'Duração mín. (s)', 1],
  ['max_duration_s', 'Duração máx. (s)', 1],
]

const COMPORTAMENTOS = [
  ['login_success', 'Login aceito'],
  ['has_recon_commands', 'Reconhecimento'],
  ['has_wget_curl', 'wget / curl'],
  ['has_file_download', 'Download de arquivo'],
  ['has_reverse_shell', 'Reverse shell'],
]

const VAZIO = {
  q: '', honeypot: '', attack_type: [], country: '', protocol: '',
  periodo: 'all', since: '', until: '', blocked: '',
  ...Object.fromEntries(NUMERICOS.map(([k]) => [k, ''])),
  ...Object.fromEntries(COMPORTAMENTOS.map(([k]) => [k, false])),
}

function montaQuery(f, sort, order, pagina) {
  const p = new URLSearchParams()
  if (f.q.trim()) p.set('q', f.q.trim())
  if (f.honeypot) p.set('honeypot', f.honeypot)
  f.attack_type.forEach(t => p.append('attack_type', t))
  if (f.country) p.append('country', f.country)
  if (f.protocol) p.append('protocol', f.protocol)
  if (f.periodo === 'custom') {
    if (f.since) p.set('since', deBrasilia(f.since))
    if (f.until) p.set('until', deBrasilia(f.until))
  } else if (f.periodo !== 'all') {
    p.set('since_hours', f.periodo)
  }
  NUMERICOS.forEach(([k]) => {
    if (f[k] === '') return
    p.set(k, k.endsWith('_confidence') ? String(Number(f[k]) / 100) : f[k])
  })
  COMPORTAMENTOS.forEach(([k]) => { if (f[k]) p.set(k, 'true') })
  if (f.blocked) p.set('blocked', f.blocked)
  p.set('sort', sort)
  p.set('order', order)
  p.set('limit', PAGINA)
  p.set('offset', pagina * PAGINA)
  return p.toString()
}

function contaAtivos(f) {
  return Object.entries(f).filter(([k, v]) =>
    k !== 'since' && k !== 'until' && (Array.isArray(v) ? v.length : v && v !== 'all')).length
}

function duracao(s) {
  const n = Math.round(Number(s) || 0)
  if (n < 60) return `${n}s`
  if (n < 3600) return `${Math.floor(n / 60)}m ${n % 60}s`
  return `${Math.floor(n / 3600)}h ${Math.floor((n % 3600) / 60)}m`
}

const num = n => (Number(n) || 0).toLocaleString('pt-BR')

// Último resultado e opções dos filtros, guardados fora do componente: trocar
// de aba desmonta a Central, e sem isto a volta mostraria "Carregando..." até a
// busca terminar. Com isto a tabela anterior aparece na hora e é atualizada
// assim que a busca nova responde.
const QUERY_INICIAL = montaQuery(VAZIO, 'created_at', 'desc', 0)
const guardado = { query: null, dados: null, opcoes: null }

export default function AttackExplorer({ onBlock, onInspect, novoAtaque = 0 }) {
  const [f, setF] = useState(VAZIO)
  const [sort, setSort] = useState('created_at')
  const [order, setOrder] = useState('desc')
  const [pagina, setPagina] = useState(0)
  const [maisFiltros, setMaisFiltros] = useState(false)
  const [opcoes, setOpcoes] = useState(guardado.opcoes)
  const [dados, setDados] = useState(() => (guardado.query === QUERY_INICIAL ? guardado.dados : null))
  const [carregando, setCarregando] = useState(false)
  const [erro, setErro] = useState('')
  const [tick, setTick] = useState(0)
  const [bloqueando, setBloqueando] = useState(null)
  const [sessaoAberta, setSessaoAberta] = useState(null)

  const query = useMemo(() => montaQuery(f, sort, order, pagina), [f, sort, order, pagina])
  const ultimaBusca = useRef(0)
  const alertaVisto = useRef(novoAtaque)

  useEffect(() => {
    authFetch('/api/attacks/filters').then(r => r.ok ? r.json() : null)
      .then(o => { if (o) { guardado.opcoes = o; setOpcoes(o) } }).catch(() => {})
  }, [])

  // Espera o usuário parar de digitar; uma busca nova cancela a anterior.
  useEffect(() => {
    const ctrl = new AbortController()
    const t = setTimeout(async () => {
      ultimaBusca.current = Date.now()
      setCarregando(true)
      try {
        const res = await authFetch(`/api/attacks/search?${query}`, { signal: ctrl.signal })
        const body = await res.json()
        if (!res.ok) throw new Error(res.status === 422 ? 'Algum filtro tem um valor inválido.' : body.detail || res.statusText)
        setDados(body)
        guardado.query = query
        guardado.dados = body
        setErro('')
      } catch (e) {
        if (e.name !== 'AbortError') setErro(e.message || 'Não foi possível buscar as sessões.')
      } finally {
        if (!ctrl.signal.aborted) setCarregando(false)
      }
    }, 300)
    return () => { clearTimeout(t); ctrl.abort() }
  }, [query, tick])

  // Reserva: se o WebSocket cair, a tabela ainda se atualiza a cada 30 s.
  useEffect(() => {
    const i = setInterval(() => setTick(n => n + 1), 30_000)
    return () => clearInterval(i)
  }, [])

  // Alerta novo pelo WebSocket (contador vindo do App): busca de novo assim que
  // passar INTERVALO_AO_VIVO_MS da última busca. Alertas que chegam no meio da
  // espera reagendam para o mesmo instante, então viram uma busca só.
  useEffect(() => {
    if (novoAtaque === alertaVisto.current) return   // montagem: a busca inicial já cobre
    alertaVisto.current = novoAtaque
    const espera = Math.max(0, ultimaBusca.current + INTERVALO_AO_VIVO_MS - Date.now())
    const t = setTimeout(() => setTick(n => n + 1), espera)
    return () => clearTimeout(t)
  }, [novoAtaque])

  const muda = (campo, valor) => { setF(prev => ({ ...prev, [campo]: valor })); setPagina(0) }
  const alternaTipo = tipo => muda('attack_type', f.attack_type.includes(tipo) ? f.attack_type.filter(t => t !== tipo) : [...f.attack_type, tipo])
  const ordena = col => {
    if (sort === col) setOrder(o => (o === 'desc' ? 'asc' : 'desc'))
    else { setSort(col); setOrder('desc') }
    setPagina(0)
  }
  const limpa = () => { setF(VAZIO); setPagina(0) }

  const bloqueia = async ip => {
    setBloqueando(ip)
    try { await onBlock(ip); setTick(n => n + 1) } finally { setBloqueando(null) }
  }

  const tiposDisponiveis = useMemo(() => {
    const vistos = new Map()
    for (const t of opcoes?.attack_types ?? []) {
      if (f.honeypot && t.honeypot !== f.honeypot) continue
      vistos.set(t.attack_type, (vistos.get(t.attack_type) ?? 0) + t.count)
    }
    return [...vistos.entries()].sort((a, b) => b[1] - a[1])
  }, [opcoes, f.honeypot])

  const ativos = contaAtivos(f)
  const total = dados?.total ?? 0
  const paginas = Math.max(1, Math.ceil(total / PAGINA))
  const itens = dados?.items ?? []

  const Th = ({ col, children }) => (
    <th className="px-4 py-2 text-left">
      {col ? (
        <button className={`exp-sort ${sort === col ? 'on' : ''}`} onClick={() => ordena(col)} aria-label={`Ordenar por ${children}`}>
          {children}{sort === col && (order === 'desc' ? <ArrowDown size={11} /> : <ArrowUp size={11} />)}
        </button>
      ) : children}
    </th>
  )

  return (
    <div className="bg-surface-800 rounded-xl border border-surface-700 flex flex-col overflow-hidden">
      <div className="px-5 py-3 border-b border-surface-700 flex items-center justify-between gap-3 flex-wrap">
        <h2 className="font-semibold text-slate-200">Explorar sessões</h2>
        <span className="text-xs text-slate-400 flex items-center gap-2">
          {carregando && <RefreshCw size={12} className="animate-spin" />}
          {dados ? `${num(total)} sessões · ${num(dados.unique_ips)} IPs` : 'Carregando...'}
        </span>
      </div>

      <div className="feed-toolbar exp-toolbar">
        <label className="search-input">
          <Search size={16} />
          <input aria-label="Buscar por IP, país ou cidade" placeholder="Buscar IP, país ou cidade..." value={f.q} onChange={e => muda('q', e.target.value)} />
        </label>
        <div className="exp-quick">
          <select aria-label="Honeypot" value={f.honeypot} onChange={e => { setF(prev => ({ ...prev, honeypot: e.target.value, attack_type: [], protocol: '' })); setPagina(0) }}>
            <option value="">Todos os honeypots</option>
            <option value="cowrie">Cowrie</option>
            <option value="dionaea">Dionaea</option>
          </select>
          <select aria-label="Período" value={f.periodo} onChange={e => muda('periodo', e.target.value)}>
            {PERIODOS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          <select aria-label="Sessões por IP" value={f.min_ip_sessions} onChange={e => muda('min_ip_sessions', e.target.value)}>
            <option value="">Qualquer quantidade</option>
            {[2, 10, 50, 100, 500, 1000].map(n => <option key={n} value={n}>IP com {n}+ sessões</option>)}
          </select>
          <button className={`exp-toggle ${maisFiltros ? 'on' : ''}`} onClick={() => setMaisFiltros(v => !v)} aria-expanded={maisFiltros}>
            <SlidersHorizontal size={14} /> Filtros{ativos ? <span className="exp-count">{ativos}</span> : null}
          </button>
          {ativos > 0 && <button className="exp-clear" onClick={limpa}><X size={13} /> Limpar</button>}
        </div>
      </div>

      {f.periodo === 'custom' && (
        <div className="exp-range">
          <label>De <input type="datetime-local" value={f.since} onChange={e => muda('since', e.target.value)} /></label>
          <label>Até <input type="datetime-local" value={f.until} onChange={e => muda('until', e.target.value)} /></label>
          <small>em {FUSO_ROTULO}</small>
        </div>
      )}

      {maisFiltros && (
        <div className="exp-panel">
          <fieldset>
            <legend>Tipo de ataque <small>previsão do modelo</small></legend>
            <div className="exp-chips">
              {tiposDisponiveis.map(([tipo, n]) => (
                <button key={tipo} aria-pressed={f.attack_type.includes(tipo)} onClick={() => alternaTipo(tipo)}>
                  {TYPE_LABELS[tipo] ?? tipo} <small>{num(n)}</small>
                </button>
              ))}
            </div>
          </fieldset>
          <div className="exp-grid">
            <label>País
              <select value={f.country} onChange={e => muda('country', e.target.value)}>
                <option value="">Todos</option>
                {(opcoes?.countries ?? []).map(c => <option key={c.country} value={c.country}>{c.country} ({num(c.count)})</option>)}
              </select>
            </label>
            <label>Protocolo (Dionaea)
              <select value={f.protocol} onChange={e => muda('protocol', e.target.value)} disabled={f.honeypot === 'cowrie'}>
                <option value="">Todos</option>
                {(opcoes?.protocols ?? []).map(p => <option key={p.protocol} value={p.protocol}>{p.protocol} ({num(p.count)})</option>)}
              </select>
            </label>
            <label>Bloqueio
              <select value={f.blocked} onChange={e => muda('blocked', e.target.value)}>
                <option value="">Todos</option>
                <option value="true">Só bloqueados</option>
                <option value="false">Só não bloqueados</option>
              </select>
            </label>
            {NUMERICOS.map(([k, rotulo, passo]) => (
              <label key={k}>{rotulo}
                <input type="number" inputMode="numeric" min="0" max={k.endsWith('_confidence') ? 100 : undefined} step={passo} value={f[k]} onChange={e => muda(k, e.target.value)} placeholder="—" />
              </label>
            ))}
          </div>
          <fieldset>
            <legend>Só sessões com</legend>
            <div className="exp-chips">
              {COMPORTAMENTOS.map(([k, rotulo]) => (
                <button key={k} aria-pressed={f[k]} onClick={() => muda(k, !f[k])}>{rotulo}</button>
              ))}
            </div>
          </fieldset>
        </div>
      )}

      {dados && Object.keys(dados.por_tipo).length > 0 && (
        <div className="exp-summary" aria-label="Sessões por tipo no resultado">
          {Object.entries(dados.por_tipo).map(([tipo, n]) => (
            <button key={tipo} onClick={() => alternaTipo(tipo)} aria-pressed={f.attack_type.includes(tipo)} title="Filtrar por este tipo">
              <Badge type={tipo} /> <b>{num(n)}</b> <small>{total ? `${((n / total) * 100).toFixed(1)}%` : ''}</small>
            </button>
          ))}
        </div>
      )}

      {erro && <div className="notice error exp-notice" role="alert"><AlertCircle size={16} /><span>{erro}</span></div>}

      <div className="attack-table-scroll exp-table">
        {dados && itens.length === 0 ? (
          <div className="empty-state">
            <ShieldCheck size={28} />
            <strong>Nenhuma sessão com esses filtros</strong>
            <span>Afrouxe algum filtro ou limpe todos.</span>
          </div>
        ) : (
          <table className="w-full text-sm">
            <thead className="sticky top-0 bg-surface-800 border-b border-surface-700">
              <tr className="text-xs text-slate-500 uppercase tracking-wider">
                <Th col="src_ip">IP origem</Th>
                <Th col="ip_sessions">Sessões do IP</Th>
                <Th col="honeypot">Honeypot</Th>
                <Th col="attack_type">Tipo</Th>
                <Th col="confidence">Confiança</Th>
                <Th col="country">País</Th>
                <Th col="login_attempts">Logins</Th>
                <Th col="command_count">Comandos</Th>
                <Th col="connection_count">Conexões</Th>
                <Th col="session_duration_s">Duração</Th>
                <Th col="created_at">Data (Brasília)</Th>
                <Th>Ação</Th>
              </tr>
            </thead>
            <tbody>
              {itens.map(a => (
                <tr key={a.session_id} className="exp-row border-b border-surface-700/50 hover:bg-surface-700/40 transition-colors"
                  title="Clique para ver o log da sessão"
                  onClick={e => { if (!e.target.closest('button')) setSessaoAberta(a.session_id) }}>
                  <td className="px-4 py-2 font-mono text-cyan-300 text-xs">
                    <button className="ip-link" onClick={() => onInspect(a.src_ip)} title={`Ver tudo o que ${a.src_ip} tentou`}>{a.src_ip}</button>
                  </td>
                  <td className="px-4 py-2 text-xs">
                    <button className="exp-ipcount" onClick={() => muda('q', a.src_ip)} title="Filtrar só este IP">{num(a.ip_sessions)}</button>
                  </td>
                  <td className="px-4 py-2"><HoneypotBadge honeypot={a.honeypot} /></td>
                  <td className="px-4 py-2"><Badge type={a.attack_type} /></td>
                  <td className="px-4 py-2"><ConfBar value={a.confidence} /></td>
                  <td className="px-4 py-2 text-slate-400 text-xs">{a.country ?? '—'}</td>
                  <td className="px-4 py-2 text-slate-300 text-xs exp-num">{a.login_attempts ? num(a.login_attempts) : '—'}{a.login_success ? <span className="exp-ok" title="Login aceito"> ✓</span> : null}</td>
                  <td className="px-4 py-2 text-slate-300 text-xs exp-num">{a.command_count ? num(a.command_count) : '—'}</td>
                  <td className="px-4 py-2 text-slate-300 text-xs exp-num">{a.connection_count ? num(a.connection_count) : '—'}</td>
                  <td className="px-4 py-2 text-slate-400 text-xs exp-num">{duracao(a.session_duration_s)}</td>
                  <td className="px-4 py-2 text-slate-500 text-xs">{dataHora(a.timestamp || a.created_at)}</td>
                  <td className="px-4 py-2 exp-acoes">
                    <button className="exp-log" onClick={() => setSessaoAberta(a.session_id)} aria-label={`Ver log da sessão de ${a.src_ip}`}>
                      <SquareTerminal size={12} /> Log
                    </button>
                    {a.blocked ? (
                      <span className="text-xs text-red-400 flex items-center gap-1"><ShieldOff size={12} /> Bloqueado</span>
                    ) : (
                      <button onClick={() => bloqueia(a.src_ip)} disabled={bloqueando === a.src_ip}
                        className="text-xs px-2 py-0.5 rounded bg-red-900/40 text-red-300 border border-red-700 hover:bg-red-800/60 disabled:opacity-50 transition-colors">
                        {bloqueando === a.src_ip ? '...' : 'Bloquear'}
                      </button>
                    )}
                  </td>
                </tr>
              ))}
            </tbody>
          </table>
        )}
      </div>

      <div className="exp-pager">
        <span>Página {num(pagina + 1)} de {num(paginas)}</span>
        <div>
          <button onClick={() => setPagina(p => p - 1)} disabled={pagina === 0}><ChevronLeft size={14} /> Anterior</button>
          <button onClick={() => setPagina(p => p + 1)} disabled={pagina + 1 >= paginas}>Próxima <ChevronRight size={14} /></button>
        </div>
      </div>

      <SessionTerminal
        sessionId={sessaoAberta}
        onClose={() => setSessaoAberta(null)}
        onInspect={ip => { setSessaoAberta(null); onInspect(ip) }}
      />
    </div>
  )
}
