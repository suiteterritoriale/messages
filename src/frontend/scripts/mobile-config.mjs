// Builds `mobile-config.json` from the environment (see
// src/features/native/mobile-config-format.mjs for what it carries) and derives
// the id of the releases that embed it. Every writer goes through here: the store
// builds (write-mobile-config.mjs), the OTA publication (publish-ota.mjs) and
// the Vite dev server (vite.config.ts).
import { createHash } from "node:crypto";
import { writeFileSync } from "node:fs";
import { join } from "node:path";

import {
  MOBILE_CONFIG_FILENAME,
  parseMobileConfig,
} from "../src/features/native/mobile-config-format.mjs";

// Must match the fallbacks of the native projects (android/app/build.gradle,
// ios/App/App/Info.plist); sso-invariants.test.ts pins them together.
const DEFAULT_AUTH_SCHEME = "stmessages";

/**
 * Whether the native app built from this environment embeds the key verifying
 * OTA bundles (capacitor.config.ts bakes it from the same variable).
 *
 * @param {Record<string, string | undefined>} env
 */
export const embedsOtaKey = (env) => Boolean(env.MOBILE_OTA_SIGNING_PUBLIC_KEY_B64);

/**
 * @param {Record<string, string | undefined>} env
 * @param {{ otaEnabled: boolean }} options
 * @returns {import("../src/features/native/mobile-config-format.mjs").MobileConfig}
 * @throws {Error} when the environment cannot make a working mobile bundle
 */
export const mobileConfigFromEnv = (env, { otaEnabled }) => {
  const apiOrigin = env.NEXT_PUBLIC_API_ORIGIN?.replace(/\/+$/, "");
  if (!apiOrigin) {
    throw new Error(
      "NEXT_PUBLIC_API_ORIGIN is required for a mobile bundle: the app has no " +
        "location to derive the backend origin from.",
    );
  }
  if (!apiOrigin.startsWith("https://") && !env.MOBILE_ALLOW_CLEARTEXT_FOR_DEV) {
    throw new Error(
      `NEXT_PUBLIC_API_ORIGIN must be an https origin, got '${apiOrigin}'.`,
    );
  }
  return parseMobileConfig({
    apiOrigin,
    authScheme: env.MOBILE_AUTH_SCHEME || DEFAULT_AUTH_SCHEME,
    otaEnabled,
  });
};

/** Add the config at the root of a bundle directory. */
export const writeMobileConfig = (dist, config) => {
  writeFileSync(join(dist, MOBILE_CONFIG_FILENAME), JSON.stringify(config));
};

/**
 * Id of a release: the build it ships and a digest of the config added to it.
 * Devices only download an id they are not already running, so without the digest
 * a config fixed or changed on the same commit would never reach them.
 *
 * The separator is not a dash: `<digits>-<sha>` is the format of the first
 * releases, which ota-version.mjs still orders by their leading number.
 *
 * @param {string} buildId
 * @param {import("../src/features/native/mobile-config-format.mjs").MobileConfig} config
 */
export const releaseId = (buildId, config) => {
  const digest = createHash("sha256").update(JSON.stringify(config)).digest("hex");
  return `${buildId}.${digest.slice(0, 8)}`;
};
