// Horários do painel: sempre em horário de Brasília, qualquer que seja o fuso
// do computador de quem abre.
//
// O banco guarda tudo em UTC, mas em formatos diferentes: o Cowrie grava com
// "Z", o Dionaea grava SEM fuso e o `created_at` do SQLite sai como
// 'AAAA-MM-DD HH:MM:SS'. Sem fuso, o navegador leria como hora local e o
// Dionaea apareceria 3 h fora — aqui todo valor sem fuso é tratado como UTC.

export const FUSO = 'America/Sao_Paulo'
export const FUSO_ROTULO = 'horário de Brasília'

// O Brasil não tem horário de verão desde 2019: o deslocamento é fixo.
export const OFFSET_BRASILIA = '-03:00'

export function paraData(valor) {
  if (!valor) return null
  if (valor instanceof Date) return Number.isNaN(valor.getTime()) ? null : valor
  let s = String(valor).trim().replace(' ', 'T').replace(/(\.\d{3})\d+/, '$1')
  if (!/(Z|[+-]\d\d:?\d\d)$/i.test(s)) s += 'Z'
  const d = new Date(s)
  return Number.isNaN(d.getTime()) ? null : d
}

export function dataHora(valor, opcoes = { dateStyle: 'short', timeStyle: 'medium' }) {
  const d = paraData(valor)
  return d ? d.toLocaleString('pt-BR', { ...opcoes, timeZone: FUSO }) : '—'
}

export function hora(valor, opcoes = { timeStyle: 'medium' }) {
  const d = paraData(valor)
  return d ? d.toLocaleTimeString('pt-BR', { ...opcoes, timeZone: FUSO }) : '—'
}

export const horaCurta = valor => hora(valor, { hour: '2-digit', minute: '2-digit' })

// <input type="datetime-local"> devolve 'AAAA-MM-DDTHH:MM' sem fuso: o que foi
// digitado é horário de Brasília.
export const deBrasilia = local => (local ? `${local}:00${OFFSET_BRASILIA}` : '')
