import type { Config } from "tailwindcss";

const config: Config = {
  content: ["./src/**/*.{js,ts,jsx,tsx,mdx}"],
  theme: {
    extend: {
      colors: {
        // Cosmic surfaces
        void: "#030712",
        abyss: "#071124",
        glass: "rgba(10, 20, 42, 0.72)",
        // Accents
        cyanSignal: "#22D3EE",
        skySignal: "#38BDF8",
        indigoSignal: "#818CF8",
        violetSignal: "#A855F7",
        // Legacy aliases (kept so any stray usage still resolves)
        obsidian: "#030712",
        navy: "#071124",
        slatePanel: "#0B1226",
        purpleSignal: "#8B5CF6",
      },
      fontFamily: {
        sans: ["Inter", "system-ui", "sans-serif"],
        mono: ["JetBrains Mono", "ui-monospace", "SFMono-Regular", "monospace"],
      },
      boxShadow: {
        "glow-cyan": "0 0 24px rgba(34, 211, 238, 0.18), 0 0 2px rgba(34, 211, 238, 0.45)",
        "glow-indigo": "0 0 24px rgba(129, 140, 248, 0.20), 0 0 2px rgba(129, 140, 248, 0.45)",
        "glow-soft": "0 0 32px rgba(56, 189, 248, 0.10)",
      },
      backgroundImage: {
        "aura-dark":
          "radial-gradient(1200px 600px at 15% -10%, rgba(34, 211, 238, 0.10), transparent 60%), radial-gradient(1000px 550px at 85% 0%, rgba(99, 102, 241, 0.12), transparent 55%), radial-gradient(900px 500px at 50% 110%, rgba(168, 85, 247, 0.08), transparent 60%)",
      },
      borderColor: {
        "glass-cyan": "rgba(34, 211, 238, 0.20)",
      },
    },
  },
  plugins: [],
};

export default config;
