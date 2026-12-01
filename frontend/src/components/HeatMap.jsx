import { useEffect, useRef, useState } from 'react'
import { Flame, RefreshCw, Table2, Grid3x3 } from 'lucide-react'
import { authFetch } from '../lib/api'
import { TYPE_LABELS } from './AttackFeed'

// Mapa de calor: sessões por tipo de ataque (linha) e janela de tempo (coluna),
// em horário de Brasília (GET /api/attacks/heatmap). A cor é uma escala
// sequencial de um tom só (âmbar), em escala logarítmica: o brute_force tem
// ~98% das sessões e, em escala linear, apagaria todas as outras linhas.

const PERIODOS = [[24, '24 horas'], [168, '7 dias'], [720, '30 dias']]
const RECARGA_MS = 60_000
const INTERVALO_AO_VIVO_MS = 15_000

const num = n => (Number(n) || 0).toLocaleString('pt-BR')

function intensidade(valor, maximo) {
  if (!valor || !maximo) return 0
  return Math.log1p(valor) / Math.log1p(maximo)
}

// Âmbar do painel (#edb84b) sobre a superfície; opacidade mínima de 0,18 para
// que 1 sessão já se distinga da célula vazia.
const corDaCelula = t => (t ? `rgba(237, 184, 75, ${(0.18 + 0.82 * t).toFixed(3)})` : undefined)

function rotuloJanela(chave, passo) {
  const [data, hora] = chave.split('T')
  const [, mes, dia] = data.split('-')
  if (passo === 24) return `${dia}/${mes}`
  const h = Number(hora)
  return `${dia}/${mes} ${String(h).padStart(2, '0')}h–${String((h + passo) % 24).padStart(2, '0')}h`
}

// Qual coluna recebe rótulo no eixo: sem amontoar texto.
function rotuloEixo(chave, i, passo) {
  const [data, hora] = chave.split('T')
  const [, mes, dia] = data.split('-')
  if (passo === 1) return i % 3 === 0 ? `${hora}h` : ''
  if (passo === 6) return hora === '00' ? `${dia}/${mes}` : ''
  return i % 5 === 0 ? `${dia}/${mes}` : ''
}

export default function HeatMap({ novoAtaque = 0 }) {
  const [hours, setHours] = useState(168)
  const [honeypot, setHoneypot] = useState('')
  const [dados, setDados] = useState(null)
  const [erro, setErro] = useState('')
  const [carregando, setCarregando] = useState(false)
  const [tick, setTick] = useState(0)
  const [tabela, setTabela] = useState(false)
  const [dica, setDica] = useState(null)
  const ultimaBusca = useRef(0)
  const alertaVisto = useRef(novoAtaque)

  useEffect(() => {
    const ctrl = new AbortController()
    const p = new URLSearchParams({ hours })
    if (honeypot) p.set('honeypot', honeypot)
    ultimaBusca.current = Date.now()
    setCarregando(true)
    authFetch(`/api/attacks/heatmap?${p}`, { signal: ctrl.signal })
      .then(async res => {
        const body = await res.json()
        if (!res.ok) throw new Error(body.detail || res.statusText)
        setDados(body)
        setErro('')
      })
      .catch(e => { if (e.name !== 'AbortError') setErro('Não foi possível carregar o mapa de calor.') })
      .finally(() => { if (!ctrl.signal.aborted) setCarregando(false) })
    return () => ctrl.abort()
  }, [hours, honeypot, tick])

  useEffect(() => {
    const i = setInterval(() => setTick(n => n + 1), RECARGA_MS)
    return () => clearInterval(i)
  }, [])

  // Alerta novo pelo WebSocket: atualiza, no máximo, a cada 15 s.
  useEffect(() => {
    if (novoAtaque === alertaVisto.current) return
    alertaVisto.current = novoAtaque
    const espera = Math.max(0, ultimaBusca.current + INTERVALO_AO_VIVO_MS - Date.now())
    const t = setTimeout(() => setTick(n => n + 1), espera)
    return () => clearTimeout(t)
  }, [novoAtaque])

  const passo = dados?.passo_horas ?? 6
  const janelas = dados?.janelas ?? []
  const tipos = dados?.tipos ?? []
  const maximo = dados?.maximo ?? 0

  const mostraDica = (e, tipo, i) => {
    const caixa = e.currentTarget.closest('.heat-panel').getBoundingClientRect()
    const alvo = e.currentTarget.getBoundingClientRect()
    setDica({
      x: alvo.left - caixa.left + alvo.width / 2,
      y: alvo.top - caixa.top,
      tipo: TYPE_LABELS[tipo.attack_type] ?? tipo.attack_type,
      janela: rotuloJanela(janelas[i], passo),
      valor: tipo.contagens[i],
    })
  }

  return (
    <div className="heat-panel bg-surface-800 rounded-xl border border-surface-700 flex flex-col">
      <div className="px-5 py-3 border-b border-surface-700 flex items-center justify-between gap-3 flex-wrap">
        <div>
          <h2 className="font-semibold text-slate-200 flex items-center gap-2"><Flame size={16} className="text-amber-300" /> Mapa de calor</h2>
          <p className="text-xs text-slate-400 mt-0.5">Sessões por tipo de ataque e janela de tempo · horário de Brasília</p>
        </div>
        <div className="heat-controles">
          {carregando && <RefreshCw size={12} className="animate-spin text-slate-400" aria-label="Atualizando" />}
          <select aria-label="Período" value={hours} onChange={e => setHours(Number(e.target.value))}>
            {PERIODOS.map(([v, l]) => <option key={v} value={v}>{l}</option>)}
          </select>
          <select aria-label="Honeypot" value={honeypot} onChange={e => setHoneypot(e.target.value)}>
            <option value="">Todos os honeypots</option>
            <option value="cowrie">Cowrie</option>
            <option value="dionaea">Dionaea</option>
          </select>
          <button className="exp-toggle" onClick={() => setTabela(v => !v)} aria-pressed={tabela}>
            {tabela ? <><Grid3x3 size={13} /> Mapa</> : <><Table2 size={13} /> Tabela</>}
          </button>
        </div>
      </div>

      {erro && <div className="notice error exp-notice" role="alert"><span>{erro}</span></div>}

      {dados && tipos.length === 0 ? (
        <div className="empty-state"><Flame size={28} /><strong>Nenhuma sessão no período</strong><span>Escolha um período maior ou outro honeypot.</span></div>
      ) : tabela ? (
        <div className="attack-table-scroll heat-tabela">
          <table className="w-full text-xs">
            <thead className="sticky top-0 bg-surface-800">
              <tr className="text-slate-500">
                <th className="px-3 py-2 text-left">Janela (Brasília)</th>
                {tipos.map(t => <th key={t.attack_type} className="px-3 py-2 text-right">{TYPE_LABELS[t.attack_type] ?? t.attack_type}</th>)}
              </tr>
            </thead>
            <tbody>
              {janelas.map((j, i) => (
                <tr key={j} className="border-t border-surface-700/50">
                  <td className="px-3 py-1.5 text-slate-400">{rotuloJanela(j, passo)}</td>
                  {tipos.map(t => <td key={t.attack_type} className="px-3 py-1.5 text-right text-slate-300 exp-num">{t.contagens[i] ? num(t.contagens[i]) : '—'}</td>)}
                </tr>
              ))}
            </tbody>
          </table>
        </div>
      ) : (
        <div className="heat-scroll" onMouseLeave={() => setDica(null)}>
          <div className="heat-grade" style={{ '--colunas': janelas.length }} role="grid" aria-label="Mapa de calor de sessões por tipo e janela de tempo">
            {tipos.map(t => (
              <div key={t.attack_type} className="heat-linha" role="row">
                <div className="heat-rotulo" role="rowheader">
                  <span>{TYPE_LABELS[t.attack_type] ?? t.attack_type}</span>
                  <small>{num(t.total)}</small>
                </div>
                {t.contagens.map((c, i) => (
                  <div key={janelas[i]} role="gridcell" tabIndex={-1}
                    className={`heat-celula ${c ? '' : 'vazia'}`}
                    style={{ background: corDaCelula(intensidade(c, maximo)) }}
                    aria-label={`${TYPE_LABELS[t.attack_type] ?? t.attack_type}, ${rotuloJanela(janelas[i], passo)}: ${num(c)} sessões`}
                    onMouseEnter={e => mostraDica(e, t, i)} />
                ))}
              </div>
            ))}
            <div className="heat-linha heat-eixo" aria-hidden="true">
              <div className="heat-rotulo" />
              {janelas.map((j, i) => <div key={j} className="heat-tick">{rotuloEixo(j, i, passo)}</div>)}
            </div>
          </div>
        </div>
      )}

      {dica && !tabela && (
        <div className="heat-dica" style={{ left: dica.x, top: dica.y }} role="status">
          <strong>{num(dica.valor)} {dica.valor === 1 ? 'sessão' : 'sessões'}</strong>
          <span>{dica.tipo}</span>
          <span>{dica.janela}</span>
        </div>
      )}

      {dados && tipos.length > 0 && (
        <div className="heat-rodape">
          <span>{num(dados.total)} sessões · janelas de {passo === 24 ? '1 dia' : `${passo} h`}</span>
          <span className="heat-legenda" aria-label={`Escala de 0 a ${num(maximo)} sessões por célula`}>
            0 <i /> {num(maximo)} <small>escala logarítmica</small>
          </span>
        </div>
      )}
    </div>
  )
}
