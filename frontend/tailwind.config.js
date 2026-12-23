/** @type {import('tailwindcss').Config} */
export default {
  content: ['./index.html', './src/**/*.{ts,tsx}'],
  theme: {
    extend: {
      colors: {
        slatebg: '#0b1120',
        surface: '#111827',
        surfacealt: '#172033',
      },
    },
  },
  plugins: [],
};
