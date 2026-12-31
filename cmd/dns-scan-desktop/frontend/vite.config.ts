import react from "@vitejs/plugin-react";
import { defineConfig } from "vite";

export default defineConfig({
  plugins: [react()],
  // WebKitGTK on older distributions lags behind current browsers.
  build: { target: "safari15", assetsInlineLimit: 0 },
});
