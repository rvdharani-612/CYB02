// Tailwind build config for actionguard/frontend (run: npm run build:css, or make assets).
// One palette: every colour name maps to a CSS variable defined ONCE in actionguard/frontend/style.css.
// The output, actionguard/frontend/tailwind.min.css, is committed: the dashboard loads no CDN at runtime.
const path = require("path");

const v = (name) => `rgb(var(--${name}) / <alpha-value>)`;
const status = (name) => ({ DEFAULT: v(name), text: v(`${name}-text`), tint: v(`${name}-tint`), line: v(`${name}-line`) });
const FRONTEND = path.join(__dirname, "..", "..", "actionguard", "frontend");

module.exports = {
  content: [path.join(FRONTEND, "index.html"), path.join(FRONTEND, "app.js")],
  theme: {
    extend: {
      // System fonts only: nothing is fetched from a font CDN.
      fontFamily: {
        sans: ["system-ui", "-apple-system", "'Segoe UI'", "Roboto", "'Helvetica Neue'", "Arial", "sans-serif"],
        mono: ["ui-monospace", "SFMono-Regular", "Menlo", "Consolas", "'Liberation Mono'", "monospace"],
      },
      colors: {
        ink: v("ink"),
        canvas: v("canvas"),
        brand: { DEFAULT: v("brand"), 2: v("brand-2"), tint: v("brand-tint"), line: v("brand-line"), soft: v("brand-soft") },
        danger: status("danger"),
        high: status("high"),
        caution: status("caution"),
        ok: status("ok"),
      },
    },
  },
  plugins: [],
};
