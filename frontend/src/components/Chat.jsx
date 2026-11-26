import { useEffect, useRef, useState } from 'react'
import { Send, Square, MessageSquare, Trash2, Database, AlertCircle, RefreshCw } from 'lucide-react'
import { authFetch } from '../lib/api'
import { ReportBody } from './Report'

// Conversa com a IA sobre os ataques (POST /api/chat). A resposta chega em
// NDJSON, um evento por linha: text, tool, error e done (ver backend/chat.py).

const SUGESTOES = [
  'Quais IPs mais atacaram nas últimas 24 horas?',
  'Teve download de malware esta semana?',
  'Quantas sessões tiveram login aceito no Cowrie?',
  'De que países vieram os ataques ao Dionaea hoje?',
]

const FERRAMENTAS = {
  buscar_sessoes: 'Buscando sessões no banco...',
  contar_por:     'Contando no banco...',
  detalhe_ip:     'Detalhando o IP...',
  resumo_geral:   'Lendo o resumo geral...',
}

const MAX_HISTORICO = 20
const MAX_CONTEUDO = 4000

// O backend aceita até 40 mensagens que começam e terminam com o usuário.
// Respostas que falharam ficam de fora, e papéis repetidos são unidos.
function montaHistorico(mensagens) {
  const saida = []
  for (const m of mensagens) {
    if (!m.content.trim()) continue
    const ultima = saida[saida.length - 1]
    if (ultima?.role === m.role) ultima.content = `${ultima.content}\n\n${m.content}`
    else saida.push({ role: m.role, content: m.content })
  }
  const recorte = saida.slice(-MAX_HISTORICO)
  while (recorte.length && recorte[0].role !== 'user') recorte.shift()
  return recorte.map(m => ({ ...m, content: m.content.slice(-MAX_CONTEUDO) }))
}

export default function Chat() {
  const [mensagens, setMensagens] = useState([])
  const [texto, setTexto] = useState('')
  const [enviando, setEnviando] = useState(false)
  const [status, setStatus] = useState('')
  const ctrlRef = useRef(null)
  const listaRef = useRef(null)

  useEffect(() => {
    const el = listaRef.current
    if (el) el.scrollTop = el.scrollHeight
  }, [mensagens, status])

  useEffect(() => () => ctrlRef.current?.abort(), [])

  const atualizaUltima = fn => setMensagens(prev => {
    if (!prev.length) return prev   // conversa apagada no meio da resposta
    const copia = [...prev]
    copia[copia.length - 1] = fn(copia[copia.length - 1])
    return copia
  })

  const envia = async pergunta => {
    const q = pergunta.trim()
    if (!q || enviando) return
    const historico = montaHistorico([...mensagens, { role: 'user', content: q }])
    setMensagens(prev => [...prev, { role: 'user', content: q }, { role: 'assistant', content: '', pendente: true }])
    setTexto('')
    setEnviando(true)
    setStatus('Pensando...')
    const ctrl = new AbortController()
    ctrlRef.current = ctrl
    try {
      const res = await authFetch('/api/chat', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ messages: historico }),
        signal: ctrl.signal,
      })
      if (!res.ok) {
        const body = await res.json().catch(() => ({}))
        throw new Error(res.status === 429 ? 'Muitas perguntas seguidas. Espere alguns minutos.' : body.detail || res.statusText)
      }
      const leitor = res.body.getReader()
      const decod = new TextDecoder()
      let resto = ''
      for (;;) {
        const { value, done } = await leitor.read()
        if (done) break
        resto += decod.decode(value, { stream: true })
        const linhas = resto.split('\n')
        resto = linhas.pop()
        for (const linha of linhas) {
          if (!linha.trim()) continue
          const ev = JSON.parse(linha)
          if (ev.type === 'text') {
            setStatus('')
            atualizaUltima(m => ({ ...m, content: m.content + ev.value }))
          } else if (ev.type === 'reset') {
            // Era só a nota do modelo antes de consultar o banco.
            atualizaUltima(m => ({ ...m, content: '' }))
          } else if (ev.type === 'tool') {
            setStatus(FERRAMENTAS[ev.value] ?? 'Consultando o banco...')
            atualizaUltima(m => ({ ...m, consultas: (m.consultas ?? 0) + 1 }))
          } else if (ev.type === 'error') {
            atualizaUltima(m => ({ ...m, erro: ev.value }))
          }
        }
      }
    } catch (e) {
      atualizaUltima(m => ({ ...m, erro: e.name === 'AbortError' ? 'Resposta interrompida.' : e.message || 'Falha na conversa.' }))
    } finally {
      atualizaUltima(m => ({ ...m, pendente: false }))
      setEnviando(false)
      setStatus('')
      ctrlRef.current = null
    }
  }

  const teclado = e => {
    if (e.key === 'Enter' && !e.shiftKey) {
      e.preventDefault()
      envia(texto)
    }
  }

  return (
    <div className="chat bg-surface-800 rounded-xl border border-surface-700">
      <div className="px-5 py-3 border-b border-surface-700 flex items-center justify-between gap-2">
        <div className="flex items-center gap-2">
          <MessageSquare size={16} className="text-cyan-400" />
          <h2 className="font-semibold text-slate-200">Pergunte à IA</h2>
        </div>
        {mensagens.length > 0 && (
          <button className="chat-limpar" onClick={() => { ctrlRef.current?.abort(); setMensagens([]) }}>
            <Trash2 size={13} /> Nova conversa
          </button>
        )}
      </div>

      <div className="chat-lista" ref={listaRef} aria-live="polite">
        {mensagens.length === 0 ? (
          <div className="chat-vazio">
            <p>Pergunte sobre os ataques registrados. A IA consulta o banco antes de responder.</p>
            <div className="chat-sugestoes">
              {SUGESTOES.map(s => <button key={s} onClick={() => envia(s)}>{s}</button>)}
            </div>
          </div>
        ) : mensagens.map((m, i) => (
          m.role === 'user' ? (
            <div key={i} className="chat-msg eu">{m.content}</div>
          ) : (
            <div key={i} className="chat-msg ia">
              {m.content && <ReportBody text={m.content} />}
              {m.pendente && status && <div className="chat-status"><RefreshCw size={12} className="animate-spin" /> {status}</div>}
              {m.erro && <div className="chat-erro"><AlertCircle size={14} /> {m.erro}</div>}
              {!m.pendente && m.consultas > 0 && (
                <div className="chat-consultas"><Database size={11} /> {m.consultas} {m.consultas === 1 ? 'consulta' : 'consultas'} ao banco</div>
              )}
            </div>
          )
        ))}
      </div>

      <form className="chat-entrada" onSubmit={e => { e.preventDefault(); envia(texto) }}>
        <textarea
          aria-label="Sua pergunta"
          placeholder="Ex.: quantos ataques de recon vieram da China ontem?"
          value={texto}
          maxLength={MAX_CONTEUDO}
          rows={2}
          onChange={e => setTexto(e.target.value)}
          onKeyDown={teclado}
        />
        {enviando ? (
          <button type="button" className="chat-enviar parar" onClick={() => ctrlRef.current?.abort()} aria-label="Parar resposta"><Square size={15} /></button>
        ) : (
          <button type="submit" className="chat-enviar" disabled={!texto.trim()} aria-label="Enviar pergunta"><Send size={15} /></button>
        )}
      </form>
      <p className="chat-nota">Respostas geradas por IA a partir do banco. Cada pergunta é uma chamada paga à API. Confira números importantes na Central de ataques.</p>
    </div>
  )
}
