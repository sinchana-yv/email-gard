/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{js,jsx}'],
  theme: {
    extend: {
      colors: {
        canvas: 'var(--canvas)',
        panel: 'var(--panel)',
        'panel-2': 'var(--panel-2)',
        ink: 'var(--ink)',
        muted: 'var(--muted)',
        faint: 'var(--faint)',
        hair: 'var(--hair)',
        hover: 'var(--hover)',
        'hover-strong': 'var(--hover-strong)',
        selected: 'var(--selected)',
        activeNav: 'var(--active-nav)',
        searchbg: 'var(--search)',
        brand: 'var(--brand)',
        rowread: 'var(--row-read)',
        chip: 'var(--chip)',
      },
      fontFamily: {
        sans: ['Inter', 'Roboto', 'system-ui', '-apple-system', 'Segoe UI', 'sans-serif'],
      },
      boxShadow: {
        panel: '0 1px 2px rgba(60, 64, 67, 0.05), 0 8px 28px rgba(60, 64, 67, 0.08)',
        float: '0 2px 6px rgba(60, 64, 67, 0.15), 0 8px 24px rgba(60, 64, 67, 0.12)',
      },
    },
  },
  plugins: [],
}
