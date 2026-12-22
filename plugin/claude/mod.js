// Local preview. Registration and session setup belong to the confirmed
// adapter. It alone supplies the next verified one-shot event.
export async function deliver($, session, next) {
  if (!session || typeof next !== "function") return false
  const event = await next(session)
  if (!event || event.version !== 1 || event.session !== session) return false
  if (event.kind === "stop") {
    await $.turn.abort()
    return true
  }
  if (event.kind !== "task" && event.kind !== "steer") return false
  if (typeof event.text !== "string" || !event.text.trim()) return false
  await $.prompt.submit(event.text, { wait: false })
  return true
}
