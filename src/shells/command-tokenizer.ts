/** A bounded Bash lexer. Words retain whether their value is known statically. */
export interface GuardWord {
  kind: 'word'
  text: string
  literal: boolean
  conditional?: 'open' | 'close'
  substitutions?: GuardToken[][]
}
type Operator = { kind: 'operator'; text: string }
export type GuardToken = GuardWord | Operator

export const MAX_GUARD_BYTES = 256 * 1024
export const MAX_GUARD_DEPTH = 5
const MAX_TOKENS = 4096
const operator = /^(?:\d*(?:<<<|<<-|<<|>>|>\||>&|<&|<>|>|<)|&>>|&>|&&|\|\||[;&|()\n])/

export function tokenizeBash(source: string, depth: number, budget: { tokens: number }) {
  const uncertainty = new Set<string>()
  let index = 0
  function skipExpansion(open: string, close: string) {
    let balance = 0
    do {
      const char = source[index++]
      if (char === '\\' && index < source.length) index++
      if (char === open) balance++
      if (char === close) balance--
    } while (balance > 0 && index < source.length)
  }
  const take = (tokens: GuardToken[], token: GuardToken) => {
    if (budget.tokens >= MAX_TOKENS) {
      uncertainty.add('token-budget')
      index = source.length
      return
    }
    budget.tokens++
    tokens.push(token)
  }

  function scan(level: number, closing: boolean): GuardToken[] {
    const tokens: GuardToken[] = []
    const heredocs: { delimiter: string; stripTabs: boolean }[] = []
    let pendingHere: string | undefined
    let parens = 0
    while (index < source.length) {
      const char = source[index]
      if (char === ')' && closing && parens === 0) { index++; return tokens }
      if (char === ' ' || char === '\t' || char === '\r') { index++; continue }
      if (source.startsWith('\\\n', index)) { index += 2; continue }
      if (char === '#') {
        const end = source.indexOf('\n', index)
        index = end === -1 ? source.length : end
        continue
      }
      const op = operator.exec(source.slice(index, index + 18))?.[0]
      if (op) {
        index += op.length
        take(tokens, { kind: 'operator', text: op })
        if (op === '(') parens++
        if (op === ')' && parens) parens--
        if (/^\d*<<-?$/.test(op)) pendingHere = op
        if (op === '\n' && heredocs.length) {
          uncertainty.add('here-document')
          for (const { delimiter, stripTabs } of heredocs.splice(0)) {
            while (index < source.length) {
              const end = source.indexOf('\n', index)
              const line = source.slice(index, end < 0 ? source.length : end).replace(/\r$/, '')
              index = end < 0 ? source.length : end + 1
              if ((stripTabs ? line.replace(/^\t+/, '') : line) === delimiter) break
            }
          }
        }
        continue
      }

      const wordStart = index
      let text = ''
      let quote = ''
      let literal = true
      const substitutions: GuardToken[][] = []
      while (index < source.length) {
        const current = source[index]
        if (!quote && /[ \t\r\n;&|()<>]/.test(current)) break
        if ((current === '"' || current === "'") && (!quote || current === quote)) {
          quote = quote ? '' : current
          index++
          continue
        }
        if (current === '\\' && quote !== "'" && index + 1 < source.length) {
          const next = source[index + 1]
          if (!quote || /[$`"\\\n]/.test(next)) {
            if (next !== '\n') text += next
            index += 2
            continue
          }
        }
        if (quote !== "'" && source.startsWith('$(', index)) {
          literal = false
          if (level >= MAX_GUARD_DEPTH || source.startsWith('$((', index)) {
            uncertainty.add(level >= MAX_GUARD_DEPTH ? 'nesting-budget' : 'arithmetic-expansion')
            index++
            skipExpansion('(', ')')
            continue
          }
          index += 2
          substitutions.push(scan(level + 1, true))
          continue
        }
        if (quote !== "'" && source.startsWith('${', index)) {
          literal = false
          uncertainty.add('parameter-expansion')
          index++
          skipExpansion('{', '}')
          continue
        }
        if (quote !== "'" && current === '`') {
          literal = false
          uncertainty.add('backtick-substitution')
          for (index++; index < source.length && source[index] !== '`'; index++) {
            if (source[index] === '\\' && index + 1 < source.length) index++
          }
          if (index < source.length) index++
          continue
        }
        if (quote !== "'" && (current === '$' || current === '`')) literal = false
        if (!quote && (/[?*[{}]/.test(current) || (current === '~' && !text))) literal = false
        text += current
        index++
      }
      if (quote) { uncertainty.add('unterminated-quote'); literal = false }
      const conditional = index - wordStart === 2 && source.startsWith(text, wordStart)
        ? text === '[[' ? 'open' : text === ']]' ? 'close' : undefined
        : undefined
      take(tokens, { kind: 'word', text, literal, ...(conditional ? { conditional } : {}),
        ...(substitutions.length ? { substitutions } : {}) })
      if (pendingHere) {
        heredocs.push({ delimiter: text, stripTabs: pendingHere.endsWith('-') })
        pendingHere = undefined
      }
    }
    if (closing) uncertainty.add('unterminated-substitution')
    if (uncertainty.has('token-budget')) {
      // An incomplete final command may have a later option that changes its effects.
      return tokens.slice(0, tokens.findLastIndex(token => token.kind === 'operator' && /^(?:&&|\|\||[;|&\n])$/.test(token.text)) + 1)
    }
    return tokens
  }

  return { tokens: scan(depth, false), uncertainty }
}
