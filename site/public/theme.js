// Runs before the first paint, so a saved theme does not flash.
try {
  var saved = localStorage.getItem('theme')
  if (saved === 'light' || saved === 'dark') document.documentElement.dataset.theme = saved
} catch (e) {
  // Storage can be blocked. The system theme is used then.
}
