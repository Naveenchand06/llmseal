<script setup>
defineProps({ parts: { type: Array, required: true } })
</script>

<template>
  <span class="break-words"><span v-for="(part, i) in parts" :key="i" :class="part.k">{{ part.t }}</span></span>
</template>
