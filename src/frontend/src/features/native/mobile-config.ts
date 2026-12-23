import { MOBILE_CONFIG_FILENAME, parseMobileConfig } from "./mobile-config-format.mjs";
import type { MobileConfig } from "./mobile-config-format.mjs";

let config: MobileConfig | null = null;
let loading: Promise<MobileConfig> | null = null;

const fetchMobileConfig = async (): Promise<MobileConfig> => {
  // The URL is the same in every bundle, so a cached response could be the one
  // of the bundle an OTA update just replaced.
  const response = await fetch(`/${MOBILE_CONFIG_FILENAME}`, { cache: "no-store" });
  if (!response.ok) {
    throw new Error(`${MOBILE_CONFIG_FILENAME} is missing (HTTP ${response.status}).`);
  }
  config = parseMobileConfig(await response.json());
  return config;
};

/**
 * Read the configuration shipped inside the running bundle. Native only: the web
 * app has no such file and never requests it.
 *
 * Rejects when the file is missing or malformed. The bootstrap then stops before
 * confirming the bundle to the updater, which restores the previous one.
 */
export const loadMobileConfig = (): Promise<MobileConfig> => {
  loading ??= fetchMobileConfig();
  return loading;
};

/**
 * The configuration read by {@link loadMobileConfig}, for the synchronous code
 * running after the bootstrap. Throws before that rather than letting a caller
 * go on with the WebView origin, which reaches no backend.
 */
export const getMobileConfig = (): MobileConfig => {
  if (!config) {
    throw new Error("The mobile config was read before the bootstrap loaded it.");
  }
  return config;
};
