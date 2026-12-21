# xqua.dev

The static homepage of xqua. It lives in this repository, next to the source
and the docs it describes. `build.sh` injects `__XQUA_VERSION__` from
`../Cargo.toml`.

## Shape

- `public/index.html`, `public/404.html`, `public/site.css`, `public/og.png`: the
  site source and qualitative social preview image. Plain HTML and CSS with one
  inline script block. The page reads in full with scripts disabled; the script
  adds reveal motion, the pinned stack, tabs, copy buttons, simulation grid, and
  a delayed page-transition fallback loader (no initial boot splash).
- `public/_redirects`: Cloudflare Workers static-asset redirects. `/install.sh`
  and `/install.ps1` return `302` to
  `https://github.com/InTacht/xqua/releases/latest/download/install.{sh,ps1}`.
- `theme.css`: the brand token (`--primary`). `site.css` uses it for the
  vermilion page accent (`#FF5B2E`).
- `build.sh`: copies `public/` and `theme.css` into `dist/`, and replaces
  `__XQUA_VERSION__` in `index.html` with the `[workspace.package]` version
  from `../Cargo.toml`. Set `XQUA_VERSION` to override that version.
- `dist/`: build output (not committed), served by Cloudflare Workers static
  assets.
- `wrangler.jsonc`: Worker `xqua-dev`, assets from `./dist`, 404 page, and
  the `xqua.dev` custom domain (attached by `wrangler deploy` only).
- CI: `.github/workflows/website.yml` uploads PR previews and deploys
  production from `main`; see `CONTRIBUTING.md`.

## Build and preview

```sh
./build.sh              # stage dist/
./build.sh --dry-run    # print the plan only
python3 -m http.server 8792 --bind 127.0.0.1 --directory dist
```

With wrangler:

```sh
npm ci             # wrangler only, the exact version in package-lock.json
npm run dev        # build, then preview http://127.0.0.1:8792
npm run check      # build, then wrangler deploy --dry-run
npm run deploy     # build, then deploy Worker xqua-dev
```

npm exists only to run wrangler. Fonts are Geist, Geist Mono, and Instrument
Serif from Google Fonts, plus GSAP and anime.js from cdnjs for progressive
motion; the page reads in full with scripts disabled.

## Content rules

- Every claim on the page comes from `README.md`, `AGENTS.md`, `CHANGELOG.md`
  or `docs/` in this repository. When those change, change the page.
- No performance numbers and no comparisons with other tools. The performance
  bars are still being verified.
- Anything that is not shipped is labelled planned, unverified or not native.
- The install section shows `https://xqua.dev/install.sh` and
  `https://xqua.dev/install.ps1`. Those paths redirect to the latest GitHub
  Release installers (`scripts/install/`).
- Zero em dashes.
