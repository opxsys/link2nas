// What the interface costs to load: bytes, paints and time until usable, with a cold
// and a warm cache, on the local network and on a slower one.
const NETWORKS = {
  local: null,
  wan: { offline: false, latency: 100, downloadThroughput: 1_250_000, uploadThroughput: 1_250_000 },
}
const ROUTES = [['/dashboard', 'tbody tr'], ['/jobs', 'tbody tr'], ['/login', 'input[type=password]']]
const median = (values) => [...values].sort((a, b) => a - b)[Math.floor(values.length / 2)]

export async function measureLoad({ browser, base, token, record }) {
  for (const [network, conditions] of Object.entries(NETWORKS)) {
    for (const [route, ready] of ROUTES) {
      const samples = { cold: [], warm: [] }
      for (let run = 0; run < 5; run++) {
        const context = await browser.newContext({ locale: 'en-US' })
        await context.addInitScript(([t, selector]) => {
          if (t) localStorage.setItem('link2nas_token', t)
          new PerformanceObserver((list) => { window.__lcp = Math.round(list.getEntries().at(-1).startTime) })
            .observe({ type: 'largest-contentful-paint', buffered: true })
          new MutationObserver((_, observer) => {
            if (!document.querySelector(selector)) return
            window.__ready = Math.round(performance.now())
            observer.disconnect()
          }).observe(document, { childList: true, subtree: true })
        }, [route === '/login' ? null : token, ready])
        const page = await context.newPage()
        const cdp = await context.newCDPSession(page)
        await cdp.send('Network.enable')
        if (conditions) await cdp.send('Network.emulateNetworkConditions', conditions)
        const paths = new Map()
        let bytes, requests
        cdp.on('Network.requestWillBeSent', (e) => paths.set(e.requestId, new URL(e.request.url).pathname))
        cdp.on('Network.loadingFinished', (e) => {
          const path = paths.get(e.requestId)
          if (!path || path.startsWith('/api/')) return
          bytes += e.encodedDataLength
          requests++
        })
        for (const cache of ['cold', 'warm']) {
          bytes = 0
          requests = 0
          if (cache === 'cold') await page.goto(base + route)
          else await page.reload()
          await page.waitForFunction(() => window.__ready)
          await page.waitForTimeout(400)
          samples[cache].push({
            ...await page.evaluate(() => ({
              fcp: Math.round(performance.getEntriesByName('first-contentful-paint')[0].startTime),
              lcp: window.__lcp, ready: window.__ready,
            })),
            kb: Math.round(bytes / 1024), requests,
          })
        }
        await context.close()
      }
      for (const [cache, runs] of Object.entries(samples)) {
        const value = (key) => median(runs.map((r) => r[key]))
        record({
          phase: 'load', network, route, cache, static_requests: value('requests'), static_kb: value('kb'),
          fcp_ms: value('fcp'), lcp_ms: value('lcp'), ready_ms: value('ready'),
        })
      }
    }
  }
}
