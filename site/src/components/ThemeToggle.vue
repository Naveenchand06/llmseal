<script setup>
function toggle() {
  const root = document.documentElement
  const dark = root.dataset.theme ? root.dataset.theme === 'dark' : matchMedia('(prefers-color-scheme: dark)').matches
  root.dataset.theme = dark ? 'light' : 'dark'
  try {
    localStorage.setItem('theme', root.dataset.theme)
  } catch {
    // Storage can be blocked. The choice then lasts until the page is closed.
  }
}
</script>

<template>
  <button type="button" class="grid size-10 place-items-center rounded-full border border-line hover:border-text" aria-label="Switch between light and dark" @click="toggle">
    <svg viewBox="0 0 20 20" class="size-4.5" aria-hidden="true"><circle cx="10" cy="10" r="7" fill="none" stroke="currentColor" stroke-width="1.8" /><path d="M10 3a7 7 0 010 14z" fill="currentColor" /></svg>
  </button>
</template>
