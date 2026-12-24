# Branding

Without `branding` the pages and the mail carry a neutral look: the name "Gatekeeper", a shield on a blue square, no footer line.

| Key | Default | Meaning |
|---|---|---|
| `name` | `Gatekeeper` | next to the mark, in the mail and in the page titles - at most 40 bytes |
| `owner` / `url` | — | the footer line of pages and mail; `url` (http or https) makes it a link and needs `owner` |
| `mark_file` | the shield | an SVG of at most 32 KiB, inlined into every page and used as favicon. Only paths, basic shapes, groups, gradients and clip paths with their presentation attributes pass; anything else - script, `style`, event handlers, links, images, text, external references - stops the start. A pointer is only `url(#id)` to an element of the file. The mark is written out anew, never passed on as it came |
| `logo_file` | the shield as PNG | the image of the code mail: a PNG of at most 64 KiB, 16 to 1024 pixels, shown 42 pixels high |
| `colors` | `#04a9f3`, `#0270a8`, `#6fd0fb` | `brand` (buttons, focus), `brand_strong` (accents on light), `brand_dark` (accents in dark mode), each `#rrggbb`; the text on a button is ink or white, whichever reads better. The default mark keeps its blue |
| `texts_file` | — | JSON like [`texts.json`](https://gitlab.com/epicsoft-networks/gatekeeper/-/blob/main/internal/i18n/texts.json): per language the texts to replace, see [`examples/texts.json`](https://gitlab.com/epicsoft-networks/gatekeeper/-/blob/main/examples/texts.json). Only keys that exist and the placeholders of the original; an unknown key stops the start |
