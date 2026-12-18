# Website

The page at <https://llmseal.naveenops.com>. Vue 3, Tailwind CSS and Vite. The build prerenders the page, so it works without JavaScript.

```sh
npm install
npm run dev
npm run build    # writes dist/
```

## Deploy on Vercel

1. Import the repository and set **Root Directory** to `site`. `vercel.json` has the rest.
2. Under Settings, Domains, add `llmseal.naveenops.com`.
3. Create the DNS record that Vercel shows, usually a `CNAME` for `llmseal`.

## Editing

- Texts in the tables, the demo scenarios and all links: `src/data.js`.
- Everything else on the page: `src/App.vue`.
- The scenarios are recorded from the real binary, and the dashboard images are real screenshots. Update them when llmseal changes.
- `vercel.json` sets a strict Content-Security-Policy. Inline scripts, `style` attributes and external files are blocked.
