<script setup>
import { computed, onBeforeUnmount, onMounted, ref } from 'vue'
import { FAKE_KEY } from '../data.js'
import { frames } from '../stream.js'
import Parts from './Parts.vue'

const list = frames(`Sure, the deployment key is ${FAKE_KEY} and it is used by the CI job.`, FAKE_KEY, '[REDACTED:AWS_ACCESS_KEY]')
const notes = {
  idle: 'Press play to start the stream.',
  fill: 'The window is filling up. Nothing is sent yet.',
  flow: 'Older text is safe and moves on to your app.',
  partial: 'A key has started. It is never cut in half, so it stays here.',
  found: 'The key is complete, recognised and replaced.',
  end: 'The stream ended. The rest is scanned and sent.',
}

const at = ref(list.length - 1)
const playing = ref(false)
const root = ref(null)
const frame = computed(() => list[at.value])
let timer
let observer

function pause() {
  playing.value = false
  clearInterval(timer)
}
function play() {
  if (at.value === list.length - 1) at.value = 0
  playing.value = true
  clearInterval(timer)
  timer = setInterval(() => {
    if (at.value < list.length - 1) at.value++
    else pause()
  }, 330)
}

onMounted(() => {
  if (matchMedia('(prefers-reduced-motion: reduce)').matches) return
  observer = new IntersectionObserver(([entry]) => {
    if (!entry.isIntersecting) return
    observer.disconnect()
    play()
  }, { threshold: 0.6 })
  observer.observe(root.value)
})
onBeforeUnmount(() => {
  pause()
  observer?.disconnect()
})
</script>

<template>
  <div ref="root" class="card overflow-hidden">
    <div class="grid lg:grid-cols-[10rem_1fr_1fr]">
      <div class="border-b border-line p-5 lg:border-r lg:border-b-0">
        <h3>New chunk</h3>
        <p class="mt-3 h-7 font-mono text-sm whitespace-pre">{{ frame.chunk }}</p>
      </div>
      <div class="border-b border-line bg-well/60 p-5 lg:border-r lg:border-b-0">
        <h3>Held back in llmseal</h3>
        <p class="mt-3 min-h-20 font-mono text-sm leading-relaxed"><Parts v-if="frame.note !== 'end'" :parts="frame.held" /></p>
      </div>
      <div class="p-5">
        <h3>Sent to your app</h3>
        <p class="mt-3 min-h-20 font-mono text-sm leading-relaxed"><Parts :parts="frame.sent" /></p>
      </div>
    </div>
    <div class="flex flex-wrap items-center gap-x-5 gap-y-3 border-t border-line px-5 py-4">
      <button type="button" class="btn w-28 py-1.5" @click="playing ? pause() : play()">{{ playing ? 'Pause' : at === list.length - 1 ? 'Replay' : 'Play' }}</button>
      <input v-model.number="at" type="range" min="0" :max="list.length - 1" class="min-w-40 flex-1 accent-model" aria-label="Position in the stream" @input="pause" />
      <p class="w-full text-muted lg:w-[26rem]">{{ notes[frame.note] }}</p>
    </div>
  </div>
</template>
