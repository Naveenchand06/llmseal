<template>
  <svg viewBox="0 0 400 330" class="h-auto w-full" role="img" aria-labelledby="topo-title">
    <title id="topo-title">Your apps talk only to llmseal. llmseal talks to the model providers and produces an audit log, metrics and a dashboard.</title>
    <defs>
      <linearGradient id="topo-gate" x1="0" y1="0" x2="1" y2="1"><stop stop-color="#ff5e7e" /><stop offset=".4" stop-color="#ff9a3d" /><stop offset="1" stop-color="#8a5cf0" /></linearGradient>
    </defs>
    <g fill="none" class="stroke-muted" stroke-width="1.5" stroke-linecap="round" stroke-linejoin="round">
      <path d="M112 44C136 44 132 110 154 110M112 110h42M112 176C136 176 132 110 154 110M148 105l6 5-6 5" />
      <path d="M246 110C268 110 264 44 282 44M246 110h36M246 110C268 110 264 176 282 176M277 39l6 5-6 5M277 105l6 5-6 5M277 171l6 5-6 5" />
      <path stroke-dasharray="3 5" d="M200 202v34M200 250H64v24M200 236v38M200 250h136v24" />
    </g>
    <g class="fill-panel stroke-line" stroke-width="1.5">
      <rect v-for="y in [24, 90, 156]" :key="`a${y}`" x="4" :y="y" width="108" height="40" rx="11" />
      <rect v-for="y in [24, 90, 156]" :key="`m${y}`" x="288" :y="y" width="108" height="40" rx="11" />
      <rect v-for="x in [4, 140, 276]" :key="`o${x}`" :x="x" y="278" width="120" height="40" rx="11" />
    </g>
    <rect x="156" y="18" width="88" height="184" rx="16" class="fill-panel" stroke="url(#topo-gate)" stroke-width="2.5" />
    <g class="fill-text text-[13.5px]" text-anchor="middle">
      <text x="58" y="49">Web app</text><text x="58" y="115">AI agent</text><text x="58" y="181">Batch job</text>
      <text x="342" y="49">OpenAI</text><text x="342" y="115">vLLM</text><text x="342" y="181">Any other</text>
      <text x="200" y="115" font-weight="600" class="text-[16px]">llmseal</text>
      <text x="64" y="303">Audit log</text><text x="200" y="303">Prometheus</text><text x="336" y="303">Dashboard</text>
    </g>
  </svg>
</template>
