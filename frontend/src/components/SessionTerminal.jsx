import { useEffect, useMemo, useState } from 'react'
import { X, Copy, Check, LoaderCircle, AlertCircle, Eye, EyeOff } from 'lucide-react'
import { authFetch } from '../lib/api'
import { dataHora, hora } from '../lib/tempo'
import { Badge, HoneypotBadge } from './AttackFeed'

// Log bruto de uma sessão, desenhado como terminal (GET /api/attacks/{id}/log).
// Os textos vêm do atacante (usuário, senha, comando): o React os escapa, e
// nada aqui é interpretado como HTML.

// Eventos do Cowrie que só descrevem o protocolo; escondidos por padrão.
const TECNICOS = new Set(['client.kex', 'telnet.option', 'session.params', 'client.size',
  'client.var', 'log.closed', 'client.fingerprint', 'direct-tcpip.data'])

function linhaCowrie(e, usuario) {
  const t = hora(e.t)
  switch (e.ev) {
    case 'session.connect':
      return { t, tom: 'dim', texto: `conexão ${e.protocol ?? ''} na porta ${e.dst_port ?? '?'}${e.src_port ? ` (origem :${e.src_port})` : ''}` }
    case 'client.version':
      return { t, tom: 'dim', texto: `cliente ${e.version}` }
    case 'login.failed':
      return { t, tom: 'erro', texto: `login recusado   ${e.username ?? ''} / ${e.password ?? ''}` }
    case 'login.success':
      return { t, tom: 'ok', texto: `login aceito     ${e.username ?? ''} / ${e.password ?? ''}` }
    case 'command.input':
      return { t, tom: 'cmd', prompt: `${usuario || 'root'}@svr04:~# `, texto: e.input ?? '' }
    case 'command.failed':
      return { t, tom: 'dim', texto: `  ↳ comando sem efeito no honeypot: ${e.input ?? ''}` }
    case 'command.success':
      return { t, tom: 'dim', texto: `  ↳ executado: ${e.input ?? ''}` }
    case 'session.file_download':
    case 'session.file_upload':
      return { t, tom: 'alerta', texto: `${e.ev.endsWith('upload') ? 'upload' : 'download'} ${e.url ?? e.filename ?? ''}${e.shasum ? `  sha256 ${e.shasum}` : ''}` }
    case 'session.file_download.failed':
      return { t, tom: 'alerta', texto: `download falhou ${e.url ?? ''}` }
    case 'telnet.exploit_attempt':
    case 'telnet.exploit_success':
      return { t, tom: 'erro', texto: e.message || e.ev }
    case 'session.closed':
      return { t, tom: 'dim', texto: `sessão encerrada${e.duration != null ? ` após ${Number(e.duration).toFixed(1)} s` : ''}` }
    default:
      return { t, tom: 'dim', texto: `${e.ev}${e.message ? `  ${e.message}` : ''}` }
  }
}

function linhaDionaea(e) {
  const t = hora(e.t)
  const extras = Object.entries(e)
    .filter(([k]) => !['t', 'protocolo', 'transporte', 'tipo', 'porta', 'porta_origem'].includes(k))
    .map(([k, v]) => `${k}: ${typeof v === 'string' ? v : JSON.stringify(v)}`)
  return {
    t,
    tom: extras.length ? 'alerta' : 'dim',
    texto: `${e.protocolo ?? '?'}/${e.transporte ?? '?'} ${e.tipo ?? ''} porta ${e.porta ?? '?'}${e.porta_origem ? ` (origem :${e.porta_origem})` : ''}`,
    extras,
  }
}

function montaLinhas(log, tecnicos) {
  if (log.honeypot !== 'cowrie') return log.eventos.map(linhaDionaea)
  let usuario = ''
  const linhas = []
  for (const e of log.eventos) {
    if (e.ev === 'login.success') usuario = e.username || usuario
    if (!tecnicos && TECNICOS.has(e.ev)) continue
    linhas.push(linhaCowrie(e, usuario))
  }
  return linhas
}

// `preloaded` recebe um log já montado (simulações do Laboratório): nada é
// buscado no servidor e a janela mostra o selo de sintético.
export default function SessionTerminal({ sessionId, onClose, onInspect, preloaded = null }) {
  const [fetched, setLog] = useState(null)
  const [erro, setErro] = useState('')
  const [tecnicos, setTecnicos] = useState(false)
  const [copiado, setCopiado] = useState(false)

  useEffect(() => {
    if (!sessionId || preloaded) return
    const ctrl = new AbortController()
    setLog(null)
    setErro('')
    authFetch(`/api/attacks/${encodeURIComponent(sessionId)}/log`, { signal: ctrl.signal })
      .then(async res => {
        const body = await res.json()
        if (!res.ok) throw new Error(body.detail || res.statusText)
        setLog(body)
      })
      .catch(e => { if (e.name !== 'AbortError') setErro(e.message || 'Não foi possível ler o log.') })
    return () => ctrl.abort()
  }, [sessionId, preloaded])

  const log = preloaded ?? fetched

  useEffect(() => {
    if (!sessionId) return
    const tecla = e => { if (e.key === 'Escape') onClose() }
    window.addEventListener('keydown', tecla)
    return () => window.removeEventListener('keydown', tecla)
  }, [sessionId, onClose])

  const linhas = useMemo(() => (log ? montaLinhas(log, tecnicos) : []), [log, tecnicos])

  if (!sessionId) return null
  const s = log?.sessao

  const copia = async () => {
    const texto = linhas.map(l => `[${l.t}] ${l.prompt ?? ''}${l.texto}${l.extras?.length ? `\n  ${l.extras.join('\n  ')}` : ''}`).join('\n')
    try { await navigator.clipboard.writeText(texto); setCopiado(true); setTimeout(() => setCopiado(false), 1500) } catch {}
  }

  return (
    <div className="ip-overlay term-overlay" role="dialog" aria-modal="true" aria-label={`Log da sessão ${sessionId}`} onClick={onClose}>
      <div className="term-janela" onClick={e => e.stopPropagation()}>
        <div className="term-barra">
          <span className="term-luzes" aria-hidden="true"><i /><i /><i /></span>
          <span className="term-titulo">{s ? `${s.src_ip} → ${s.honeypot}` : 'carregando...'} · sessão {sessionId}</span>
          <button className="ip-close" onClick={onClose} aria-label="Fechar"><X size={16} /></button>
        </div>

        {s && (
          <div className="term-info">
            {s.synthetic && <span className="lab-tag">Sintético</span>}
            <HoneypotBadge honeypot={s.honeypot} />
            <Badge type={s.attack_type} />
            {onInspect ? <button className="ip-link" onClick={() => onInspect(s.src_ip)}>{s.src_ip}</button> : <span className="font-mono text-cyan-300">{s.src_ip}</span>}
            {s.country && <span>{s.country}</span>}
            <span>{dataHora(s.timestamp)} (Brasília)</span>
            <span>{Number(s.session_duration_s || 0).toFixed(1)} s</span>
            <span className="term-acoes">
              {log.honeypot === 'cowrie' && (
                <button onClick={() => setTecnicos(v => !v)} aria-pressed={tecnicos}>
                  {tecnicos ? <EyeOff size={13} /> : <Eye size={13} />} eventos técnicos
                </button>
              )}
              <button onClick={copia} disabled={!linhas.length}>{copiado ? <Check size={13} /> : <Copy size={13} />} {copiado ? 'copiado' : 'copiar'}</button>
            </span>
          </div>
        )}

        {s?.synthetic && (
          <div className="sim-aviso">
            Enviado pela outra VM pelo Laboratório. As linhas são de demonstração e não vieram do honeypot.
          </div>
        )}

        <div className="term-corpo">
          {erro && <div className="term-linha erro"><AlertCircle size={13} /> {erro}</div>}
          {!log && !erro && <div className="term-linha dim"><LoaderCircle size={13} className="animate-spin" /> lendo o log do honeypot...</div>}
          {log && linhas.length === 0 && (
            <div className="term-linha dim">
              Nenhum evento encontrado no log para esta sessão. Ela pode ser de antes da rotação dos logs, ou o log foi truncado.
            </div>
          )}
          {linhas.map((l, i) => (
            <div key={i} className={`term-linha ${l.tom}`}>
              <span className="term-t">[{l.t}]</span>
              {l.prompt && <span className="term-prompt">{l.prompt}</span>}
              <span className="term-texto">{l.texto}</span>
              {l.extras?.map((x, j) => <div key={j} className="term-extra">{x}</div>)}
            </div>
          ))}
          {log && (log.truncado || log.parcial) && (
            <div className="term-linha alerta">
              {log.truncado ? `Mostrando ${log.eventos.length} de ${log.total} eventos.` : 'Leitura interrompida: sessão longa demais para ler de uma vez.'}
            </div>
          )}
        </div>
        {log && <div className="term-rodape">{log.total} {log.total === 1 ? 'evento' : 'eventos'} {s?.synthetic ? 'simulados' : 'no log'} · horários em Brasília · Esc fecha</div>}
      </div>
    </div>
  )
}
