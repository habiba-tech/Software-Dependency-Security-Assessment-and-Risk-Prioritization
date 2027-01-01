/** @type {import('tailwindcss').Config} */
export default {
  content: ["./index.html", "./src/**/*.{js,ts,jsx,tsx}"],
  theme: {
    extend: {
      colors: {
        bg: "#0B1220",
        surface: "#111C2E",
        elevated: "#16243A",
        border: "#24344D",
        text: {
          primary: "#E6EDF7",
          secondary: "#9AAEC9",
          muted: "#6E85A3",
        },
        accent: {
          cyan: "#22D3EE",
          blue: "#3B82F6",
        },
        status: {
          danger: "#EF4444",
          warn: "#F59E0B",
          success: "#10B981",
        },
        tier: {
          critical: "#EF4444",
          high: "#F97316",
          medium: "#F59E0B",
          low: "#38BDF8",
          none: "#10B981",
        },
      },
      fontFamily: {
        sans: ["Inter", "ui-sans-serif", "system-ui", "sans-serif"],
        mono: ["ui-monospace", "SFMono-Regular", "Consolas", "monospace"],
      },
      boxShadow: {
        panel: "0 1px 2px rgba(0,0,0,0.35), 0 0 0 1px rgba(36,52,77,0.7)",
      },
    },
  },
  plugins: [],
};
