// Writes the rendered page into dist/index.html, so that search engines, link
// previews and visitors without JavaScript get the full content.
import { readFile, writeFile } from 'node:fs/promises'
import { render } from './.ssr/entry-server.js'

const file = new URL('./dist/index.html', import.meta.url)
const html = await readFile(file, 'utf8')
if (!html.includes('<!--app-->')) throw new Error('placeholder missing in index.html')
const app = await render()
if (/\sstyle="/.test(app)) throw new Error('inline styles would be blocked by the CSP')
await writeFile(file, html.replace('<!--app-->', () => app))
