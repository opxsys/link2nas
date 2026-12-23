// Writes .br and .gz next to the built text files. The server sends them as they
// are, so nothing is compressed at run time and no dependency is needed.
import { readdirSync, readFileSync, writeFileSync } from 'node:fs'
import { join } from 'node:path'
import { brotliCompressSync, constants, gzipSync } from 'node:zlib'
import type { Plugin } from 'vite'

const TEXT = /\.(js|css|html|svg|json)$/
const WORTH_IT = 1024

export function precompress(): Plugin {
  let outDir = 'dist'
  return {
    name: 'link2nas-precompress',
    apply: 'build',
    configResolved: (config) => { outDir = join(config.root, config.build.outDir) },
    closeBundle() {
      for (const entry of readdirSync(outDir, { recursive: true, withFileTypes: true })) {
        if (!entry.isFile() || !TEXT.test(entry.name)) continue
        const path = join(entry.parentPath, entry.name)
        const content = readFileSync(path)
        if (content.length < WORTH_IT) continue
        writeFileSync(`${path}.gz`, gzipSync(content, { level: 9 }))
        writeFileSync(`${path}.br`, brotliCompressSync(content, {
          params: { [constants.BROTLI_PARAM_QUALITY]: constants.BROTLI_MAX_QUALITY },
        }))
      }
    },
  }
}
