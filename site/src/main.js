import { createApp, createSSRApp } from 'vue'
import App from './App.vue'
import './style.css'

const root = document.getElementById('app')
// The built page is prerendered and gets hydrated; `npm run dev` starts empty.
;(root.firstElementChild ? createSSRApp : createApp)(App).mount(root)
