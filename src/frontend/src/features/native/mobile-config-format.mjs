/**
 * Format of `mobile-config.json`, the only environment-specific file of a
 * mobile bundle. The web build carries no environment, so one build serves every
 * deployment; this file is added next to its `index.html` when the bundle is
 * embedded in the native apps or published over the air.
 *
 * Shared by the app that reads it (mobile-config.ts) and the node scripts that
 * write it (scripts/mobile-config.mjs), so that a file the app would refuse
 * cannot be shipped. Plain ESM with JSDoc for that reason, like ota-version.mjs.
 */

export const MOBILE_CONFIG_FILENAME = "mobile-config.json";

/**
 * @typedef {object} MobileConfig
 * @property {string} apiOrigin Origin of the backend, which the WebView cannot
 *   derive from its own location.
 * @property {string} authScheme Deep-link scheme ending the OIDC flow. One per
 *   environment, so that two installed apps never claim the same callback. The
 *   Android manifest and the iOS Info.plist declare the same value, and the
 *   backend allowlists it (MOBILE_AUTH_CALLBACK_SCHEMES).
 * @property {boolean} otaEnabled Whether the native app embeds the key that
 *   verifies OTA bundles. False makes the app ignore any OTA manifest.
 */

/**
 * @param {unknown} value
 * @returns {boolean}
 */
const isHttpOrigin = (value) => {
  if (typeof value !== "string" || !/^https?:\/\//.test(value)) {
    return false;
  }
  try {
    return new URL(value).origin === value;
  } catch {
    return false;
  }
};

/**
 * Check a decoded `mobile-config.json`, dropping the keys the app ignores.
 *
 * @param {unknown} value
 * @returns {MobileConfig}
 * @throws {Error} when a value is missing or malformed
 */
export const parseMobileConfig = (value) => {
  const { apiOrigin, authScheme, otaEnabled } = Object(value);
  if (!isHttpOrigin(apiOrigin)) {
    throw new Error(
      `Invalid mobile config: apiOrigin must be an absolute origin, got '${apiOrigin}'.`,
    );
  }
  // Lowercase only: both OSes lowercase the scheme of an incoming link, so any
  // other casing would never match the callback.
  if (typeof authScheme !== "string" || !/^[a-z][a-z0-9+.-]*$/.test(authScheme)) {
    throw new Error(
      `Invalid mobile config: authScheme must be a lowercase URL scheme, got '${authScheme}'.`,
    );
  }
  if (typeof otaEnabled !== "boolean") {
    throw new Error(
      `Invalid mobile config: otaEnabled must be a boolean, got '${otaEnabled}'.`,
    );
  }
  return { apiOrigin, authScheme, otaEnabled };
};
