<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { scenarios } from '../data.js'
import Parts from './Parts.vue'
import Action from './Action.vue'

const FULL = ['send', 'wire1', 'key', 'limits', 'scan', 'policy', 'wire2', 'model', 'wire3', 'scanOut', 'policyOut', 'wire4', 'reply']
const SHORT = ['send', 'wire1', 'key', 'limits', 'scan', 'policy', 'wire4', 'reply']

const current = ref(scenarios[0])
const path = computed(() => (current.value.receives ? FULL : SHORT))
// The last step is the resting state. It is also what the prerendered page shows.
const step = ref(FULL.length - 1)
const playing = computed(() => step.value < path.value.length - 1)
const root = ref(null)
let timer
let observer

const reached = (name) => {
  const i = path.value.indexOf(name)
  return i !== -1 && i <= step.value
}
const wire = (name) => ({
  on: reached(name),
  live: path.value[step.value] === name,
  stop: reached(name) && name === 'wire4' && current.value.status !== 200,
})
const dim = (name) => (reached(name) ? 'opacity-100' : 'opacity-25')

function play(scenario) {
  clearInterval(timer)
  current.value = scenario
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) {
    step.value = path.value.length - 1
    return
  }
  step.value = 0
  timer = setInterval(() => {
    if (playing.value) step.value++
    else clearInterval(timer)
  }, 420)
}

onMounted(() => {
  observer = new IntersectionObserver(([entry]) => {
    if (!entry.isIntersecting) return
    observer.disconnect()
    play(current.value)
  }, { threshold: 0.35 })
  observer.observe(root.value)
})
onBeforeUnmount(() => {
  clearInterval(timer)
  observer?.disconnect()
})
</script>

<template>
  <div ref="root">
    <div class="flex flex-wrap gap-2" role="group" aria-label="Choose a message">
      <button
        v-for="s in scenarios" :key="s.id" type="button" :aria-pressed="s.id === current.id"
        class="rounded-full border px-4 py-2 text-[.95rem] font-medium transition-colors"
        :class="s.id === current.id ? 'border-text bg-text text-ink' : 'border-line bg-panel hover:border-text'"
        @click="play(s)"
      >{{ s.label }}</button>
    </div>

    <div class="mt-5 grid grid-cols-1 lg:grid-cols-[minmax(0,1fr)_3.5rem_minmax(0,1.15fr)_3.5rem_minmax(0,1fr)] lg:grid-rows-[minmax(13rem,auto)_minmax(15.75rem,auto)]">
      <section class="card p-5 lg:rounded-b-none lg:border-b-0">
        <h3>Your app sends</h3>
        <p class="mt-3 font-mono text-sm leading-relaxed"><Parts :parts="current.sends" /></p>
      </section>

      <div class="wire h-10 lg:h-auto" :class="wire('wire1')" aria-hidden="true"><svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 8l5 5 5-5" /></svg></div>

      <section class="gate rounded-2xl p-5 lg:rounded-b-none lg:border-b-0">
        <h3>llmseal checks the request</h3>
        <dl class="mt-3 grid grid-cols-[4.5rem_1fr] gap-y-1.5 text-[.95rem]">
          <dt class="text-muted">Key</dt><dd class="transition-opacity" :class="dim('key')"><Action action="allow" /></dd>
          <dt class="text-muted">Limits</dt><dd class="transition-opacity" :class="dim('limits')"><Action action="allow" /></dd>
          <dt class="text-muted">Scan</dt>
          <dd class="font-mono text-[.82rem] leading-6 transition-opacity" :class="dim('scan')">
            <span v-for="f in current.found" :key="f" class="block">{{ f }}</span>
            <span v-if="!current.found.length">nothing found</span>
          </dd>
          <dt class="text-muted">Policy</dt><dd class="transition-opacity" :class="dim('policy')"><Action :action="current.action" /></dd>
        </dl>
      </section>

      <div class="wire h-10 lg:h-auto" :class="wire('wire2')" aria-hidden="true"><svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 8l5 5 5-5" /></svg></div>

      <section class="card rounded-b-none border-b-0 p-5">
        <h3>The model receives</h3>
        <p v-if="current.receives" class="mt-3 font-mono text-sm leading-relaxed transition-opacity" :class="dim('model')"><Parts :parts="current.receives" /></p>
        <p v-else class="mt-3 text-muted transition-opacity" :class="dim('reply')">Nothing. The request never left your network.</p>
      </section>

      <section class="card rounded-t-none p-5 lg:col-start-5 lg:row-start-2">
        <h3>The model answers</h3>
        <p v-if="current.answers" class="mt-3 font-mono text-sm leading-relaxed transition-opacity" :class="dim('model')"><Parts :parts="current.answers" /></p>
        <p v-else class="mt-3 text-muted transition-opacity" :class="dim('reply')">It was never called, so nothing was billed.</p>
      </section>

      <div class="wire back h-10 lg:col-start-4 lg:row-start-2 lg:h-auto" :class="wire('wire3')" aria-hidden="true"><svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 8l5 5 5-5" /></svg></div>

      <section class="gate gate-end rounded-2xl p-5 lg:col-start-3 lg:row-start-2 lg:rounded-t-none lg:border-t-0">
        <h3>llmseal checks the answer</h3>
        <dl v-if="current.answers" class="mt-3 grid grid-cols-[4.5rem_1fr] gap-y-1.5 text-[.95rem]">
          <dt class="text-muted">Scan</dt>
          <dd class="font-mono text-[.82rem] leading-6 transition-opacity" :class="dim('scanOut')">
            <span v-for="f in current.foundOut" :key="f" class="block">{{ f }}</span>
            <span v-if="!current.foundOut.length">nothing found</span>
          </dd>
          <dt class="text-muted">Policy</dt><dd class="transition-opacity" :class="dim('policyOut')"><Action :action="current.actionOut" /></dd>
        </dl>
        <p v-else class="mt-3 text-muted transition-opacity" :class="dim('reply')">No answer to check.</p>
      </section>

      <div class="wire back h-10 lg:col-start-2 lg:row-start-2 lg:h-auto" :class="wire('wire4')" aria-hidden="true"><svg viewBox="0 0 16 16" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M3 8l5 5 5-5" /></svg></div>

      <section class="card p-5 lg:col-start-1 lg:row-start-2 lg:rounded-t-none">
        <h3>Your app gets</h3>
        <div class="mt-3 transition-opacity" :class="dim('reply')">
          <p class="font-medium" :class="current.status === 200 ? 'text-pass' : 'text-block'">{{ current.status === 200 ? '200 OK' : '403 Forbidden' }}</p>
          <p class="mt-1 font-mono text-sm leading-relaxed"><Parts :parts="current.gets" /></p>
        </div>
      </section>
    </div>

    <p class="card mt-4 px-5 py-3 font-mono text-[.8rem] leading-relaxed text-muted break-words">
      <span class="font-sans text-[.95rem] font-medium text-text">Audit log keeps</span>
      <span class="ml-3 transition-opacity" :class="dim('reply')">{{ current.log }}</span>
    </p>
    <p class="mt-3 text-sm text-muted">Recorded from the real binary in front of a mock model that echoes its input. Log entries are shortened.</p>
  </div>
</template>
