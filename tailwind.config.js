/** @type {import('tailwindcss').Config} */
export default {
  darkMode: 'class',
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
        row: '0 1px 2px rgba(60, 64, 67, 0.3), 0 2px 6px rgba(60, 64, 67, 0.15)',
        compose: '0 12px 40px rgba(0, 0, 0, 0.28)',
      },
      keyframes: {
        'fade-in': {
          from: { opacity: '0' },
          to: { opacity: '1' },
        },
        'slide-up': {
          from: { opacity: '0', transform: 'translateY(12px) scale(0.99)' },
          to: { opacity: '1', transform: 'translateY(0) scale(1)' },
        },
        'slide-in-left': {
          from: { transform: 'translateX(-100%)' },
          to: { transform: 'translateX(0)' },
        },
        'toast-in': {
          from: { opacity: '0', transform: 'translateY(10px)' },
          to: { opacity: '1', transform: 'translateY(0)' },
        },
        'pop-in': {
          from: { opacity: '0', transform: 'translateY(-4px) scale(0.98)' },
          to: { opacity: '1', transform: 'translateY(0) scale(1)' },
        },
      },
      animation: {
        'fade-in': 'fade-in 150ms ease-out both',
        'slide-up': 'slide-up 180ms cubic-bezier(0.2, 0, 0, 1) both',
        'slide-in-left': 'slide-in-left 200ms cubic-bezier(0.2, 0, 0, 1) both',
        'toast-in': 'toast-in 200ms cubic-bezier(0.2, 0, 0, 1) both',
        'pop-in': 'pop-in 120ms ease-out both',
      },
    },
  },
  plugins: [],
}
