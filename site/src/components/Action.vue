<script setup>
defineProps({ action: { type: String, required: true } })
const tone = { allow: 'text-pass', redact: 'text-redact', block: 'text-block' }
const icon = { allow: 'M3.5 8.5l3 3 6-7', redact: 'M3 8h10', block: 'M4 4l8 8M12 4l-8 8' }
</script>

<template>
  <span class="inline-flex items-center gap-1.5 font-medium" :class="tone[action]">
    <svg viewBox="0 0 16 16" class="size-3.5" fill="none" stroke="currentColor" :stroke-width="action === 'redact' ? 4 : 2.2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path :d="icon[action]" /></svg>
    {{ action }}
  </span>
</template>
