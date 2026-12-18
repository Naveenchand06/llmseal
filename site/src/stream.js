// The release rule of internal/proxy/stream.go, reduced to one finding and a
// small window, so that it can be watched. See docs/adr/0003-streaming-window.md.
const isSpace = (c) => c === ' '

export function frames(text, secret, placeholder, { chunk = 4, window = 24 } = {}) {
  const start = text.indexOf(secret)
  const end = start + secret.length
  const show = (from, to, length) => {
    // Parts of text[from, to), with the secret replaced once it is complete.
    if (start < from || start >= to) return [{ t: text.slice(from, to) }]
    const done = length >= end
    return [
      { t: text.slice(from, start) },
      done ? { t: placeholder, k: 'seal' } : { t: text.slice(start, to), k: 'hit' },
      { t: done ? text.slice(end, to) : '' },
    ].filter((part) => part.t)
  }

  const out = [{ chunk: '', length: 0, held: [], sent: [], note: 'idle' }]
  let released = 0
  for (let n = chunk; ; n += chunk) {
    const length = Math.min(n, text.length)
    const last = length === text.length
    let cut = last ? length : Math.max(0, length - window)
    // Never cut inside a run of non-space characters. This keeps keys whole.
    while (!last && cut > 0 && !isSpace(text[cut - 1]) && !isSpace(text[cut])) cut--
    released = Math.max(released, cut)
    const note = last ? 'end' : length > start && length < end ? 'partial' : length >= end && released <= start ? 'found' : released === 0 ? 'fill' : 'flow'
    out.push({
      chunk: text.slice(n - chunk, length), length, note,
      held: show(released, length, length), sent: released ? show(0, released, length) : [],
    })
    if (last) return out
  }
}
