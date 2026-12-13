import { defineConfig } from "vite";
import react from "@vitejs/plugin-react";

export default defineConfig({
  // Relative asset URLs, so the same build works at any path: the GitHub Release
  // zip, the Vite preview, and the console bundled into the Python wheel (/ui/).
  base: "./",
  plugins: [react()],
  server: { port: 5173 },
});
