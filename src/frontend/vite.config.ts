import { execSync } from 'node:child_process';
import { defineConfig, type Plugin } from 'vite';
import react from '@vitejs/plugin-react';
import legacy from '@vitejs/plugin-legacy';
import { tanstackRouter } from '@tanstack/router-plugin/vite';
import { visualizer } from 'rollup-plugin-visualizer';
import path from 'node:path';

import pkg from './package.json';
import { embedsOtaKey, mobileConfigFromEnv } from './scripts/mobile-config.mjs';
import { MOBILE_CONFIG_FILENAME } from './src/features/native/mobile-config-format.mjs';

// Single source of truth for supported browsers; drives which polyfills the
// legacy plugin injects (see the `legacy` plugin below).
const browserslist = pkg.browserslist;
// A per-build version stamp, baked in as `__SOURCE_VERSION__`. Used to cache-bust
// the runtime-fetched locale JSONs (their URLs are otherwise fixed, so a CDN /
// browser keeps serving a stale copy after a deploy — a half-translated UI).
// Resolution order, most authoritative first:
//   - SOURCE_VERSION   commit SHA — injected by Scalingo's buildpack natively
//                      (full 40 chars), passed as a build-arg from our CI Docker
//                      build, and by the Makefile for container builds
//   - `git`            host builds / any context that ships the .git dir
//   - timestamp        last-resort, still unique from one deploy to the next
// Commit stamps are pinned to 8 chars so every environment reports the same id
// as the OTA release (MOBILE_OTA_BUILD_ID, `git rev-parse --short=8`).
const sourceVersion =
  process.env.SOURCE_VERSION?.slice(0, 8) ||
  (() => {
    try {
      return execSync('git rev-parse --short=8 HEAD', {
        stdio: ['ignore', 'pipe', 'ignore'],
      })
        .toString()
        .trim();
    } catch {
      return `t${Date.now()}`;
    }
  })();

// A bundle gets its mobile config after the build (see scripts/mobile-config.mjs),
// so during a hot reload session nobody writes it: serve it from the env instead.
const serveMobileConfig = (): Plugin => ({
  name: 'serve-mobile-config',
  configureServer(server) {
    server.middlewares.use(`/${MOBILE_CONFIG_FILENAME}`, (_req, res, next) => {
      try {
        const config = mobileConfigFromEnv(process.env, {
          otaEnabled: embedsOtaKey(process.env),
        });
        res.setHeader('Content-Type', 'application/json');
        res.end(JSON.stringify(config));
      } catch (error) {
        next(error);
      }
    });
  },
});

export default defineConfig({
  define: {
    __SOURCE_VERSION__: JSON.stringify(sourceVersion),
    // The web app's own version, shown to users (see use-app-version.ts). Read
    // from package.json — unlike the native apps, which version separately in
    // capacitor.config.ts because they ship on the stores' cadence, not ours.
    __WEB_APP_VERSION__: JSON.stringify(pkg.version),
  },
  plugins: [
    // See ./tsr.config.json for tanstackRouter config
    tanstackRouter(),
    react(),
    serveMobileConfig(),
    // Polyfill runtime APIs missing from our oldest supported browsers (see the
    // `browserslist` field in package.json — floor is Chromium 109 on Windows 7).
    // Those browsers still support ES modules, so they load the modern bundle;
    // we don't ship a separate nomodule bundle (renderLegacyChunks: false) and
    // only inject the missing polyfills into the modern build. `modernPolyfills`
    // is usage-driven: Babel derives the exact core-js modules from the code
    // (app + dependencies like BlockNote's `marks.toReversed()`), so future
    // ES20xx gaps are covered without hand-writing shims. modernTargets is
    // pinned to our browserslist so both the injected polyfills and esbuild's
    // syntax target track our declared 109 floor rather than the plugin's own
    // default baseline (chrome>=105).
    legacy({
      renderLegacyChunks: false,
      modernPolyfills: true,
      modernTargets: browserslist,
    }),
    // Opt-in bundle analyzer: emits bundle-stats.json next to the project
    // root when ANALYZE=1. Consumed by `npm run analyze` (see Makefile).
    process.env.ANALYZE === '1' &&
      (visualizer({
        filename: 'bundle-stats.json',
        template: 'raw-data',
        gzipSize: true,
      }) as Plugin),
  ].filter(Boolean) as Plugin[],
  server: {
    host: '0.0.0.0',
    port: 3000,
    strictPort: true,
  },
  preview: {
    host: '0.0.0.0',
    port: 3000,
    strictPort: true,
  },
  resolve: {
    alias: {
      '@': path.resolve(__dirname, './src'),
    },
  },
  // Runtime configuration comes from the backend /config endpoint; the only
  // build-time env vars left are NEXT_PUBLIC_API_ORIGIN and the deprecated
  // NEXT_PUBLIC_* fallbacks (see features/config/resolve.ts). envPrefix tells
  // Vite which env vars to expose to client code at build time.
  // MOBILE_DEV_SERVER_URL (exact-name "prefix") lets ota.ts detect a mobile
  // hot reload session (see capacitor.config.ts) and skip the OTA check there.
  // What a mobile bundle needs to know about its environment does not belong
  // here: it goes through mobile-config.json, so one build serves them all.
  envPrefix: ['NEXT_PUBLIC_', 'MOBILE_DEV_SERVER_URL'],
  build: {
    outDir: 'dist',
    sourcemap: false,
    minify: 'oxc',
  },
});
