// Roll a channel back to an already-published OTA version, without rebuilding
// anything: re-point `channels/<channel>/manifest.json` at the release metadata
// archived by publish-ota.mjs (`channels/<channel>/releases/<version>.json`)
// under a *higher* `sequence`. Devices order releases by that counter, not by
// the build id, so they follow the manifest "backward" — that is the whole
// point of the sequence field (see src/features/native/ota.ts).
//
// On a Scalingo-driven channel the nominal rollback is to redeploy the old
// commit, which re-flips the manifest the same way while keeping mobile and web
// in step (see docs/mobile-release.md, "Publishing from Scalingo deploys");
// this script is the dev/emergency path.
//
// Limits, printed as they apply:
// - Releases published before the sequence era have no archived metadata (the
//   encrypted checksum/sessionKey lived only in the overwritten manifest);
//   remediation is to check out the old git ref and republish.
// - Devices running a pre-sequence client only compare build counts and will
//   ignore the rollback until they receive a sequence-aware build.
// - A device that blacklisted the target version (it failed to boot there)
//   will skip it; recovery for those is a new forward publish.
//
// Usage: node scripts/rollback-ota.mjs --version <id> [--channel <name>]
// The id is the full one printed at publish time (`<build>.<config digest>`).
// The channel falls back to the MOBILE_OTA_CHANNEL env var.
import { parseArgs } from "node:util";

import { repointChannel, validateChannel, validateVersion } from "./ota-lib.mjs";

const { values } = parseArgs({
  options: {
    version: { type: "string" },
    channel: { type: "string" },
  },
});

const channel = values.channel ?? process.env.MOBILE_OTA_CHANNEL;
if (!values.version || !channel) {
  console.error(
    "Usage: node scripts/rollback-ota.mjs --version <id> [--channel <name>]\n" +
      "The channel may also come from the MOBILE_OTA_CHANNEL env var.",
  );
  process.exit(1);
}
validateChannel(channel);
validateVersion(values.version);
const { version } = values;

const moved = await repointChannel(channel, version, {
  rolledBackAt: new Date().toISOString(),
});
if (moved) {
  console.log(
    `Rolled channel '${channel}' back to ${version} (sequence ` +
      `${moved.sequence}, was ${moved.previousVersion ?? "unpublished"}).\n` +
      "Devices apply it at next launch or foreground (30 min throttle). " +
      "Devices still on a pre-sequence client will NOT downgrade, and any " +
      "device that blacklisted this version after a failed boot will skip it.",
  );
}
