# Pass Image Assets

Default Apple Wallet PNG icons (`icon.png`, `icon@2x.png`, `icon@3x.png`, `logo.png`, `logo@2x.png`) are generated automatically in memory with a clean three-stripe mark, so you do not need to supply any images to get started.

## Optional Local Overrides

Everything in `assets/` except this README is gitignored (PNGs and original JPG/HEIC photos alike) so personal headshots and custom logos stay local. Drop any of these PNG files into this `assets/` directory to override the built-in defaults:

- `icon.png` (29x29), `icon@2x.png` (58x58), `icon@3x.png` (87x87)
- `logo.png` (up to 160x50), `logo@2x.png` (up to 320x100), `logo@3x.png` (up to 480x150)

When a custom `logo.png` is present, `logoText` is omitted automatically so your custom wordmark is not duplicated.

## Member Headshots

Pass `--photo ./assets/member.png` when adding a member (or update later with `npm run members -- update-photo --serial <id> --photo ./assets/member.png`) to display a crisp square portrait headshot in the top-right corner of the pass.

For sharp Retina rendering on both iPhone and Apple Watch, place matching scaled PNGs alongside the base file:

- `member.png` (90x90)
- `member@2x.png` (180x180)
- `member@3x.png` (270x270)

The pass builder automatically picks up sibling `@2x` and `@3x` files when present.
