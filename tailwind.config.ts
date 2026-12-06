import type { Config } from "tailwindcss";

export default {
  content: ["./index.html", "./frontend/**/*.{ts,tsx}"],
  theme: {
    extend: {
      colors: {
        midnight: "#070D1A",
        surface: "#0E172A",
        surfaceAlt: "#13203B",
        borderSubtle: "#1E2E4F",
      },
    },
  },
  plugins: [],
} satisfies Config;