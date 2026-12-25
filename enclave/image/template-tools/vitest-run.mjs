// `vitest` with this tool's own modules for what a checkout imports and doesn't hold: Vite looks from the test's file alone.
import { fileURLToPath } from "node:url";
import { parseCLI, startVitest } from "vitest/node";

const ownModules = {
  name: "own-modules",
  enforce: "pre",
  async resolveId(name, importer, options) {
    if (!importer || /^[./\0]|^[a-z]+:/.test(name)) return null;
    const found = await this.resolve(name, importer, { ...options, skipSelf: true });
    if (found) return found;
    try {
      return { id: fileURLToPath(import.meta.resolve(name)), external: true };
    } catch {
      return null;
    }
  },
};
const { filter, options } = parseCLI(["vitest", ...process.argv.slice(2)]);
const vitest = await startVitest("test", filter, { ...options, run: true, watch: false }, { plugins: [ownModules] });
await vitest?.close();
