import type { Config } from "tailwindcss";

const config: Config = {
  content: [
    "./app/**/*.{js,ts,jsx,tsx,mdx}",
    "./components/**/*.{js,ts,jsx,tsx,mdx}",
    "./lib/**/*.{js,ts,jsx,tsx,mdx}",
  ],
  theme: {
    extend: {
      colors: {
        ws: {
          bg: {
            root: "#FFFFFF",
            raised: "#FFFFFF",
            surface: "#F2F2F2",
            hover: "#E8E8E8",
            active: "#E0E0E0",
            input: "#F2F2F2",
          },
          border: {
            subtle: "#EEEEEE",
            DEFAULT: "#E5E5E5",
            strong: "#D0D0D0",
          },
          text: {
            primary: "#0F0F0F",
            secondary: "#606060",
            tertiary: "#909090",
            quaternary: "#B0B0B0",
          },
          accent: {
            DEFAULT: "#FF0000",
            hover: "#CC0000",
            muted: "rgba(255, 0, 0, 0.08)",
            border: "rgba(255, 0, 0, 0.2)",
          },
          link: {
            DEFAULT: "#065FD4",
            hover: "#0047AB",
          },
          success: {
            DEFAULT: "#2BA640",
            muted: "rgba(43, 166, 64, 0.08)",
            border: "rgba(43, 166, 64, 0.2)",
          },
          warning: {
            DEFAULT: "#FB8C00",
            muted: "rgba(251, 140, 0, 0.08)",
            border: "rgba(251, 140, 0, 0.2)",
          },
          error: {
            DEFAULT: "#FF0000",
            muted: "rgba(255, 0, 0, 0.08)",
            border: "rgba(255, 0, 0, 0.2)",
          },
          info: {
            DEFAULT: "#065FD4",
            muted: "rgba(6, 95, 212, 0.08)",
            border: "rgba(6, 95, 212, 0.2)",
          },
        },
      },
      fontFamily: {
        sans: ['"Roboto"', "-apple-system", "BlinkMacSystemFont", '"Segoe UI"', "Helvetica", "Arial", "sans-serif"],
        mono: ['"Roboto Mono"', '"SF Mono"', '"Cascadia Code"', "monospace"],
      },
      borderRadius: {
        ws: "12px",
        "ws-sm": "8px",
        "ws-xs": "4px",
      },
    },
  },
  plugins: [],
};

export default config;
