# Brand folder

The product's name, logo and colour come from one `brand.json`. The app reads
`branding/brand.local/` when it has a `brand.json` (git-ignored, your own edition),
otherwise this folder (the public edition).

| Field | Meaning |
|---|---|
| `name`, `name_ar` | Product name in English and Arabic (`name_ar` empty = English name in both languages) |
| `short_name`, `slug` | Short label; lowercase id |
| `tagline`, `tagline_ar` | One line under the name on the sign-in page and sidebar |
| `logo` | SVG/PNG mark in this folder, shown on the sign-in page and sidebar |
| `favicon` | Browser-tab icon (empty = the logo) |
| `art` | Large faint background mark for the sidebar and sign-in board: the logo's shape without its tile (empty = no art) |
| `theme` | Optional CSS file overriding the colour tokens of `frontend/src/styles/theme.css` |
| `theme_color` | Browser chrome colour |

To make your own: copy this folder to `branding/brand.local/`, edit `brand.json`,
replace `logo.svg`, then restart the API (`.\scripts\dev.ps1 start` or `docker compose up -d`).
