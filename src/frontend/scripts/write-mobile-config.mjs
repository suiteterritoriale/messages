// Adds `mobile-config.json` to the freshly built `dist/`, before `cap sync`
// embeds it in the native projects (npm run mobile:build).
import { embedsOtaKey, mobileConfigFromEnv, writeMobileConfig } from "./mobile-config.mjs";

writeMobileConfig(
  "./dist",
  mobileConfigFromEnv(process.env, { otaEnabled: embedsOtaKey(process.env) }),
);
