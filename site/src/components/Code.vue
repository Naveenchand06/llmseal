<script setup>
import { ref } from 'vue'
const props = defineProps({ code: { type: String, required: true }, label: { type: String, required: true } })
const state = ref('Copy')
async function copy() {
  try {
    await navigator.clipboard.writeText(props.code)
    state.value = 'Copied'
  } catch {
    state.value = 'Select the text to copy it'
  }
  setTimeout(() => (state.value = 'Copy'), 1800)
}
</script>

<template>
  <div class="card min-w-0 overflow-hidden">
    <div class="flex items-center justify-between gap-4 border-b border-line px-4 py-2 text-sm">
      <span class="text-muted">{{ label }}</span>
      <button type="button" class="rounded px-2 py-1 font-medium hover:bg-well" aria-live="polite" @click="copy">{{ state }}</button>
    </div>
    <pre class="overflow-x-auto p-4 font-mono text-[.84rem] leading-relaxed" tabindex="0"><code>{{ code }}</code></pre>
  </div>
</template>
