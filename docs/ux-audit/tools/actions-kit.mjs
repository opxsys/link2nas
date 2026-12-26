// Shared by the action checks: read the API back, and wait for an effect.

// Sent again once: the server may close an idle connection just as it is reused.
// The calls made here give the same result when repeated.
const call = (url, options) => fetch(url, options).catch(() => fetch(url, options))

export const apiReader = (env, token) => async (path) => {
  const response = await call(env.BASE_URL + path, { headers: { 'X-Api-Key': token } })
  if (!response.ok) throw new Error(`GET ${path}: ${response.status}`)
  return response.json()
}

export const apiWriter = (env, token) => async (path, body) => {
  const response = await call(env.BASE_URL + path, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', 'X-Api-Key': token },
    body: JSON.stringify(body),
  })
  if (!response.ok) throw new Error(`POST ${path}: ${response.status}`)
}

/** Waits up to 15 s for `probe` to be true; records and prints the outcome. */
export const checker = (failures) => async (what, probe) => {
  for (let i = 0; i < 60; i++) {
    if (await probe()) return console.log('OK', what)
    await new Promise((resolve) => setTimeout(resolve, 250))
  }
  failures.push(what)
  console.log('KO', what)
}
