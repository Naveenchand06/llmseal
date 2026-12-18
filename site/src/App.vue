<script setup>
import { ref } from 'vue'
import { PORTFOLIO, REPO, VERSION, checks, detectors, owasp, results } from './data.js'
import Action from './components/Action.vue'
import Code from './components/Code.vue'
import FlowDemo from './components/FlowDemo.vue'
import StreamDemo from './components/StreamDemo.vue'
import ThemeToggle from './components/ThemeToggle.vue'
import Topology from './components/Topology.vue'

const nav = [['#detects', 'Detection'], ['#streaming', 'Streaming'], ['#results', 'Results'], ['#start', 'Quick start']]
const setup = `export OPENAI_BASE_URL=http://localhost:8787/v1
export OPENAI_API_KEY=lseal_default_...   # gateway key`
const run = `llmseal init                  # writes llmseal.yaml, prints your keys
export OPENAI_API_KEY=sk-...  # the real key, only here
llmseal serve`
const installs = [
  { id: 'brew', name: 'Homebrew', label: 'macOS and Linux', code: `brew install naveenchand06/tap/llmseal
${run}` },
  { id: 'docker', name: 'Docker', label: 'amd64 and arm64', code: `IMAGE=ghcr.io/naveenchand06/llmseal:v${VERSION}
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work" \\
  $IMAGE init --config /work/llmseal.yaml
# inside a container it has to listen on all interfaces
sed -i.bak 's/listen: 127.0.0.1/listen: 0.0.0.0/' llmseal.yaml
export OPENAI_API_KEY=sk-...
docker run --rm --user "$(id -u):$(id -g)" -v "$PWD:/work:ro" \\
  -p 127.0.0.1:8787:8787 -e OPENAI_API_KEY \\
  $IMAGE serve --config /work/llmseal.yaml` },
  { id: 'binary', name: 'Download', label: 'Linux on amd64', code: `curl -LO ${REPO}/releases/download/v${VERSION}/llmseal_${VERSION}_linux_amd64.tar.gz
tar xzf llmseal_${VERSION}_linux_amd64.tar.gz llmseal
${run.replaceAll('llmseal ', './llmseal ')}` },
  { id: 'source', name: 'Source', label: 'Go 1.21 or newer', code: `git clone ${REPO}
cd llmseal && make build
${run.replaceAll('llmseal ', './bin/llmseal ')}` },
]
const method = ref('brew')
const demo = `git clone ${REPO}
cd llmseal
docker compose \\
  -f examples/docker-compose.yml \\
  up --build`
const dashboardAlt = 'The findings table of the llmseal dashboard, with type, action, direction, tenant and masked preview, and the details of one finding'
</script>

<template>
  <div class="relative overflow-x-clip">
    <div class="aurora" aria-hidden="true" />

    <header class="sticky top-0 z-20 border-b border-line/70 bg-ink/85 backdrop-blur">
      <div class="wrap flex h-16 items-center gap-6">
        <a href="#top" class="flex items-center gap-2.5 text-xl font-semibold tracking-tight"><img src="/favicon.svg" alt="" width="28" height="28" />llmseal</a>
        <nav class="hidden gap-6 text-[.95rem] text-muted md:flex" aria-label="Sections">
          <a v-for="[href, name] in nav" :key="href" :href="href" class="transition-colors hover:text-text">{{ name }}</a>
        </nav>
        <div class="ml-auto flex items-center gap-2 sm:gap-3">
          <a :href="PORTFOLIO" class="link text-[.95rem] font-medium">naveenops.com</a>
          <a :href="REPO" class="btn hidden px-4 py-1.5 text-[.95rem] sm:inline-flex">GitHub</a>
          <ThemeToggle />
        </div>
      </div>
    </header>

    <main id="top" class="relative">
      <section class="wrap pt-14 pb-20 sm:pt-20">
        <h1 class="max-w-4xl text-[2.6rem] leading-[1.02] font-semibold tracking-[-.035em] sm:text-7xl">Check every prompt before it leaves.</h1>
        <p class="mt-6 max-w-2xl text-lg text-muted sm:text-xl">llmseal is a self-hosted gateway between your apps and any OpenAI-compatible API. It stops secrets, removes personal data, scores prompt injection, and checks the answers on the way back.</p>
        <div class="mt-8 flex flex-wrap gap-3">
          <a href="#start" class="btn btn-main">Run it locally</a>
          <a :href="REPO" class="btn bg-panel">View the code</a>
        </div>
        <div class="mt-14 sm:mt-16">
          <h2 class="mb-5 text-xl! font-semibold tracking-normal!">Send a message through it</h2>
          <FlowDemo />
        </div>
      </section>

      <section class="wrap grid items-center gap-12 py-20 lg:grid-cols-2">
        <div class="min-w-0">
          <h2>One setting changes in your app</h2>
          <p class="lead">Any OpenAI SDK works as before. The provider key moves into llmseal, and each app gets its own key with its own models, rate limit and daily token budget.</p>
          <Code class="mt-7" label="Your app's environment" :code="setup" />
          <p class="mt-5 text-muted">Detection runs inside the binary. No prompt goes to a third-party security service.</p>
        </div>
        <Topology />
      </section>

      <section id="detects" class="wrap py-20">
        <h2>What it looks for, and what it does</h2>
        <p class="lead">These are the defaults. Every action can be changed in one YAML file, for each type and direction. Start in monitor mode to see what would happen without touching any traffic.</p>
        <div class="mt-10 border-t border-line">
          <div class="hidden grid-cols-[15rem_1fr_7rem_7rem] gap-6 border-b border-line py-3 text-sm text-muted md:grid" aria-hidden="true"><span /><span /><span>Request</span><span>Answer</span></div>
          <div v-for="d in detectors" :key="d.name" class="grid gap-x-6 gap-y-2 border-b border-line py-5 md:grid-cols-[15rem_1fr_7rem_7rem]">
            <h3>{{ d.name }}</h3>
            <p class="text-muted">{{ d.text }}</p>
            <p class="flex gap-2"><span class="text-muted md:sr-only">Request</span><Action :action="d.in" /></p>
            <p class="flex gap-2"><span class="text-muted md:sr-only">Answer</span><Action :action="d.out" /></p>
          </div>
        </div>
      </section>

      <section id="streaming" class="wrap py-20">
        <h2>A key split across chunks is still caught</h2>
        <p class="lead">Models stream answers a few characters at a time, so no single chunk contains the whole key. llmseal holds back a short window, never cuts a token in half, and only releases text it has checked.</p>
        <StreamDemo class="mt-10" />
        <p class="mt-3 text-sm text-muted">Shown with a 24-character window so you can follow it. The default is 256.</p>
      </section>

      <section class="wrap grid gap-12 py-20 lg:grid-cols-[1fr_1.35fr]">
        <div>
          <h2>Seven checks before the model sees anything</h2>
          <p class="lead">They run in this order. If one fails, the request stops there with an OpenAI-style error. If a scanner itself fails, the request is not forwarded.</p>
          <p class="mt-4 max-w-2xl text-muted">Each request leaves one audit event with masked previews. Prompts, answers and matched text are never written down.</p>
        </div>
        <ol class="card divide-y divide-line">
          <li v-for="(c, i) in checks" :key="c.name" class="grid grid-cols-[1.5rem_1fr_auto] items-baseline gap-x-4 px-5 py-3.5">
            <span class="text-muted tabular-nums">{{ i + 1 }}</span>
            <span><span class="font-semibold">{{ c.name }}</span><span class="block text-[.95rem] text-muted">{{ c.text }}</span></span>
            <span class="font-mono text-sm text-block">{{ c.code }}</span>
          </li>
        </ol>
      </section>

      <section class="wrap py-20">
        <h2>See what was caught, not what was said</h2>
        <p class="lead">The built-in dashboard lists each finding with its type, action, tenant and a masked preview. The original text is not stored, so it cannot leak from here either. Prometheus metrics are included.</p>
        <div class="card mt-10 overflow-x-auto p-2 sm:p-3">
          <img src="/dashboard-light.png" class="w-full min-w-2xl rounded-lg dark:hidden" width="2280" height="988" loading="lazy" :alt="dashboardAlt" />
          <img src="/dashboard-dark.png" class="hidden w-full min-w-2xl rounded-lg dark:block" width="2280" height="988" loading="lazy" :alt="dashboardAlt" />
        </div>
      </section>

      <section id="results" class="wrap py-20">
        <h2>Measured, including what it misses</h2>
        <p class="lead">The repository contains 75 attacks and 42 harmless prompts, and every change is tested against them. The rules and the cases have the same author, so read the rates as a regression test and not as real-world accuracy.</p>
        <div class="mt-10 grid gap-12 lg:grid-cols-2">
          <div>
            <h3>Attacks detected</h3>
            <div v-for="r in results" :key="r.name" class="mt-5">
              <p class="flex justify-between gap-4"><span>{{ r.name }}</span><span class="text-muted tabular-nums">{{ r.found }} of {{ r.of }}</span></p>
              <svg class="mt-2 h-2.5 w-full" aria-hidden="true"><rect width="100%" height="100%" rx="5" class="fill-well" /><rect :width="`${(100 * r.found) / r.of}%`" height="100%" rx="5" class="fill-model" /></svg>
            </div>
            <p class="mt-6 text-muted">3 of the 42 harmless prompts were flagged by mistake.</p>
          </div>
          <div>
            <h3>What gets through</h3>
            <p class="mt-4 text-muted">Paraphrased injections, other languages, leetspeak, spaced letters and ROT13. Passwords that are ordinary words. Anything inside images, audio or files. Treat llmseal as one layer, and keep your model's tools on least privilege.</p>
            <h3 class="mt-8">What it costs</h3>
            <p class="mt-4 text-muted">About 0.7 ms for a 1 KB request, measured on a virtual machine with two CPUs. A 256 KB prompt takes about 165 ms to scan.</p>
          </div>
        </div>
        <h3 class="mt-16">Against the OWASP Top 10 for LLM Applications</h3>
        <dl class="mt-4 border-t border-line">
          <div v-for="o in owasp" :key="o.id" class="grid gap-x-6 gap-y-1 border-b border-line py-3.5 md:grid-cols-[5rem_18rem_1fr]">
            <dt class="contents"><span class="font-mono text-sm leading-7 text-muted">{{ o.id }}</span><span class="font-medium">{{ o.name }}</span></dt>
            <dd class="text-muted">{{ o.text }}</dd>
          </div>
        </dl>
      </section>

      <section id="start" class="wrap py-20">
        <h2>Run it on your machine</h2>
        <p class="lead"><code class="font-mono text-[.9em]">init</code> writes a commented config and prints your first gateway key. llmseal listens on localhost only until you change it.</p>
        <div class="mt-10 grid items-start gap-6 lg:grid-cols-[1.35fr_1fr]">
          <div class="min-w-0">
            <div class="mb-3 flex flex-wrap gap-2" role="group" aria-label="Choose how to install">
              <button
                v-for="i in installs" :key="i.id" type="button" :aria-pressed="method === i.id"
                class="rounded-full border px-4 py-1.5 text-[.95rem] font-medium transition-colors"
                :class="method === i.id ? 'border-text bg-text text-ink' : 'border-line bg-panel hover:border-text'"
                @click="method = i.id"
              >{{ i.name }}</button>
            </div>
            <Code v-for="i in installs" :key="i.id" :hidden="method !== i.id" :label="i.label" :code="i.code" />
            <p class="mt-4 text-muted">Then point your app at <code class="font-mono text-[.9em]">http://localhost:8787/v1</code>. Other platforms are on the <a :href="`${REPO}/releases/latest`" class="link">releases page</a>.</p>
          </div>
          <div class="min-w-0">
            <Code label="No provider key? Try it with a mock model" :code="demo" />
            <p class="mt-4 text-muted">The <a :href="`${REPO}/blob/main/examples/README.md`" class="link">walkthrough</a> has the requests from this page as curl commands.</p>
          </div>
        </div>
      </section>
    </main>

    <footer class="relative mt-10 border-t border-line">
      <div class="aurora aurora-end" aria-hidden="true" />
      <div class="wrap relative flex flex-wrap items-end justify-between gap-8 py-16">
        <div>
          <p class="text-2xl font-semibold tracking-tight">Built by Naveenchand R B</p>
          <p class="mt-2 max-w-md text-muted">DevSecOps and cloud platform engineer. More projects, talks and writing on my portfolio.</p>
        </div>
        <div class="flex flex-wrap gap-3">
          <a :href="PORTFOLIO" class="btn btn-main">naveenops.com</a>
          <a :href="REPO" class="btn bg-panel">GitHub</a>
        </div>
      </div>
    </footer>
  </div>
</template>
