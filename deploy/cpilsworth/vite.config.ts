// cf deploy delegates the build to Vite; the plugin reads cloudflare.config.ts.
import { defineConfig } from "vite";
import { cloudflare } from "@cloudflare/vite-plugin";

export default defineConfig({ plugins: [cloudflare()] });
