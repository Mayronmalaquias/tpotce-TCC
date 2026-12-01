import { useEffect, useState } from 'react'
import { authFetch } from '../lib/api'
import { dataHora } from '../lib/tempo'

export default function AttackSimulations() {
  const [sessions, setSessions] = useState([])
  const [status, setStatus] = useState('loading')

  useEffect(() => {
    const controller = new AbortController()
    const refresh = async () => {
      try {
        const response = await authFetch('/api/lab/simulations', { signal: controller.signal })
        if (!response.ok) throw new Error('Falha ao consultar simulações')
        const data = await response.json()
        if (controller.signal.aborted) return
        setSessions(data)
        setStatus('ready')
      } catch {
        if (!controller.signal.aborted) setStatus('error')
      }
    }
    refresh()
    const interval = setInterval(refresh, 5000)
    return () => {
      clearInterval(interval)
      controller.abort()
    }
  }, [])

  return (
    <section className="bg-surface-800 rounded-xl border border-surface-700 p-4 space-y-3">
      <h2 className="font-semibold">Simulações recebidas</h2>
      {status === 'loading' && <p>Carregando simulações…</p>}
      {status === 'error' && <p role="status">Falha ao atualizar as simulações.</p>}
      {status === 'ready' && !sessions.length && <p>Nenhuma simulação recebida da outra VM.</p>}
      {sessions.map(session => (
        <details key={session.run_id} className="rounded-lg border border-surface-700 p-3">
          <summary className="cursor-pointer">
            <span className="lab-tag mr-2">Simulação</span>
            <strong>{session.titulo}</strong> · {dataHora(session.ts)}
          </summary>
          <div className="mt-3 space-y-2">
            <p>{session.mede}</p>
            <p>Origem observada na entrega: {
              session.observed_source_ip && session.observed_source_ip !== 'unknown'
                ? session.observed_source_ip : 'IP indisponível'
            }</p>
            {session.simulation?.text && (
              <pre className="rounded bg-surface-900 p-3 whitespace-pre-wrap break-words">
                {session.simulation.text}
              </pre>
            )}
          </div>
        </details>
      ))}
    </section>
  )
}
