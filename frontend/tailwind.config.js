/** @type {import('tailwindcss').Config} */
module.exports = {
  content: [
    './pages/**/*.{js,ts,jsx,tsx,mdx}',
    './components/**/*.{js,ts,jsx,tsx,mdx}',
    './app/**/*.{js,ts,jsx,tsx,mdx}',
  ],
  theme: {
    extend: {
      colors: {
        'siem-dark': '#0a0e27',
        'siem-card': '#1a1f3a',
        'siem-border': '#2a2f4a',
      },
    },
  },
  plugins: [],
}

