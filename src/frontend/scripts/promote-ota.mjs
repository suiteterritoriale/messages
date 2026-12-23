// Point a channel at the release `publish-ota.mjs --stage-only` uploaded, once the
// deployment it belongs to has succeeded: devices must never be offered a bundle
// whose backend is not serving yet.
//
// Takes the environment of the staging step, from which it derives the same
// release id. Scalingo has no node after its build and runs the python
// equivalent instead (deploy/paas/scalingo_ota_promote.py).
//
// Usage: node scripts/promote-ota.mjs [--version <build id>] [--channel <name>]
// Defaults: the SOURCE_VERSION and MOBILE_OTA_CHANNEL env vars.
import { parseArgs } from "node:util";

import { otaRelease, repointChannel, requireEnv, validateChannel } from "./ota-lib.mjs";

const { values } = parseArgs({
  options: {
    version: { type: "string" },
    channel: { type: "string" },
  },
});

const channel = validateChannel(values.channel ?? requireEnv("MOBILE_OTA_CHANNEL"));
const { version } = otaRelease(values.version);

const moved = await repointChannel(channel, version);
if (moved) {
  console.log(
    `Promoted ${version} on channel '${channel}' (sequence ${moved.sequence}, ` +
      `was ${moved.previousVersion ?? "unpublished"}).`,
  );
}
