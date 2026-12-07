import { defineConfig } from "tsup";

export default defineConfig({
  entry: ["src/index.ts", "src/cli.ts", "src/mcp-bin.ts"],
  format: ["esm"],
  target: "node22",
  outDir: "dist",
  clean: true,
  sourcemap: true,
  dts: true,
  // The Git dependency builds during npm ci. Ship its compiled helpers in
  // our bundle so installed packages also work with lifecycle scripts off.
  noExternal: [/^@lidless-labs\/effect-operator-kit(?:\/|$)/],
  banner: {
    js: "#!/usr/bin/env node",
  },
});
