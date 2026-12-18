# BEAR Working Group website

A static, dependency-free website for the OpenSSF BEAR Working Group.

## Files

- `index.html` — the whole site (single page, anchor navigation)
- `styles.css` — design tokens, layout, and responsive styles
- `script.js` — small progressive enhancements (active nav, scroll reveal)
- `bearlogo.png` — the official BEAR logo, full figure (transparent background)
- `bear-head.png` — square bust crop of the logo for the header/footer mark
- `favicon.png` — bear-head favicon

## Preview locally

Open `index.html` directly in a browser, or serve the folder:

```sh
cd website
python3 -m http.server 8000
```

Then visit <http://localhost:8000>.

## Testing

The site has dependency-free tests (Node 22+) that check the HTML structure,
local asset references, in-page links, and the JavaScript syntax:

```sh
node --test website/tests/site.test.mjs
```

CI runs them on every pull request that touches `website/`.

## Editing

Content lives in `index.html`; colors, type, and spacing are defined as custom
properties at the top of `styles.css`. Fonts (Fraunces + Inter) load from Google
Fonts with system fallbacks, so the site still reads well offline.

## Deploying

Any static host works: GitHub Pages, Cloudflare Pages, Netlify, or the
OpenSSF-managed infrastructure. No build step is required.
