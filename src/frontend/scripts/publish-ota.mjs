// Publish a *signed* mobile OTA bundle. The bucket is world-readable, so a
// substituted zip would be arbitrary code in the WebView: every bundle is
// therefore encrypted+signed (Capgo v2, RSA+AES) with a per-instance private
// key before upload. The native updater verifies it against the public key
// baked into the app (see capacitor.config.ts, `publicKey`).
//
// Flow: add `mobile-config.json` to a copy of the web build (see
// mobile-config.mjs) → `capgo bundle zip` (→ plaintext sha256) → `capgo bundle encrypt`
// (→ encrypted `*_encrypted.zip`, an encrypted checksum and an ivSessionKey) →
// upload the encrypted zip as `channels/<channel>/bundles/<version>.zip` →
// archive the release metadata as `channels/<channel>/releases/<version>.json`
// (immutable, consumed by rollback-ota.mjs) → write
// `channels/<channel>/manifest.json` carrying that checksum + sessionKey plus a
// monotonic `sequence`, which the app passes back to
// CapacitorUpdater.download() (see src/features/native/ota.ts).
//
// Each channel is a self-contained folder, bundles included. The same web build
// can be published on several channels, but each bundle embeds the config of its
// environment: never copy a bundle across channels, publish the build on each.
//
// `--stage-only` uploads the bundle and archives the release metadata but
// leaves the channel manifest untouched — a deploy pipeline stages before the
// deployment and only flips the manifest once it succeeded (promote-ota.mjs, or
// deploy/paas/scalingo_ota_promote.py on Scalingo). The downgrade guard and the
// sequence bump both belong to the manifest write, so the mode skips them. A
// release already staged is left as it is, unless `--force` is passed.
//
// Usage: node scripts/publish-ota.mjs [--version <build id>] [--channel <name>]
//        [--dist ./dist] [--force] [--stage-only] [--release-id-file <path>]
// The build id falls back to the SOURCE_VERSION env var, the channel to
// MOBILE_OTA_CHANNEL. The id of the release is the build id followed by a digest
// of the config; `--release-id-file` saves it with the channel, for a flip that
// cannot compute it.
import { execFileSync } from "node:child_process";
import {
  cpSync,
  existsSync,
  mkdtempSync,
  readFileSync,
  rmSync,
  statSync,
  writeFileSync,
} from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { parseArgs } from "node:util";

import { PutObjectCommand } from "@aws-sdk/client-s3";

import { compareVersionCounts } from "../src/features/native/ota-version.mjs";
import { writeMobileConfig } from "./mobile-config.mjs";
import {
  bundleKey,
  computeNextSequence,
  manifestKey,
  objectExists,
  otaConfig,
  otaRelease,
  readJson,
  releaseKey,
  requireEnv,
  validateChannel,
  writeManifest,
  writeRelease,
} from "./ota-lib.mjs";

const { values } = parseArgs({
  options: {
    version: { type: "string" },
    channel: { type: "string" },
    dist: { type: "string", default: "./dist" },
    force: { type: "boolean", default: false },
    "stage-only": { type: "boolean", default: false },
    "release-id-file": { type: "string" },
  },
});
const stageOnly = values["stage-only"];

const channel = validateChannel(values.channel ?? requireEnv("MOBILE_OTA_CHANNEL"));
const { version, config: mobileConfig } = otaRelease(values.version);
const { dist } = values;

if (!existsSync(dist) || !statSync(dist).isDirectory()) {
  console.error(`Dist directory not found: ${dist}`);
  process.exit(1);
}

// Run a Capgo CLI subcommand and return the JSON it prints on stdout (`--json`).
// The CLI decorates progress on stderr, so we slice from the first `{` to the
// last `}` to stay robust against any stray prefix.
const capgo = (args) => {
  const out = execFileSync("npx", ["--no-install", "@capgo/cli", ...args], {
    encoding: "utf8",
  });
  const json = out.slice(out.indexOf("{"), out.lastIndexOf("}") + 1);
  return JSON.parse(json);
};

const appId = process.env.MOBILE_APP_ID ?? "local.suitenumerique.messages";

// The CLI writes the zip (and its `*_encrypted.zip` sibling) next to the cwd.
const zipName = `${version}.zip`;
const encryptedZip = `${zipName}_encrypted.zip`;

const { client, bucket, prefix } = otaConfig();
const channelManifestKey = manifestKey(prefix, channel);
const channelBundleKey = bundleKey(prefix, channel, version);

const saveReleaseId = () => {
  if (values["release-id-file"]) {
    writeFileSync(values["release-id-file"], `${version} ${channel}\n`);
  }
};

// Every encryption draws a new session key. When the same version is deployed
// again the channel already points at it, and the manifest keeps the session key
// of the first upload: replacing the zip would make it undecryptable for all the
// devices that have yet to download it.
if (
  stageOnly &&
  !values.force &&
  (await objectExists({ client, bucket }, channelBundleKey)) &&
  (await objectExists({ client, bucket }, releaseKey(prefix, channel, version)))
) {
  saveReleaseId();
  console.log(`OTA bundle ${version} is already staged on channel '${channel}'.`);
  process.exit(0);
}

// Both blocks below belong to the manifest write, which --stage-only leaves to
// the postdeploy flip: the guard's role there is played by "the flip only runs
// on a successful deployment", and the sequence is attributed at flip time.
let sequence = null;
if (!stageOnly) {
  // Publish-side mirror of the client's *legacy* downgrade guard (see ota.ts):
  // a device still running a pre-sequence client orders releases by the hybrid
  // id's count and refuses a manifest that does not order above what it runs,
  // so publishing one could only strand it. Sequence-aware clients follow the
  // counter regardless, and sha ids cannot be ordered at all, so the guard
  // only bites on hybrid-era ids. Fail fast — before the zip/encrypt work —
  // unless it is an idempotent republish of the exact same version (e.g. a CI
  // retry).
  const existing = await readJson({ client, bucket }, channelManifestKey);
  if (existing && existing.version !== version && !values.force) {
    const order = compareVersionCounts(version, existing.version);
    if (order !== null && order <= 0) {
      console.error(
        `Refusing to publish ${version} to channel '${channel}': it does not ` +
          `order above the current ${existing.version}. To move the channel ` +
          "back to an already-published version, use `make mobile-ota-rollback " +
          "VERSION=<x>` (the sanctioned downgrade path); pass --force only if " +
          "you really know better.",
      );
      process.exit(1);
    }
  }

  // Monotonic release counter: bumped on every manifest write, --force and
  // same-version republish included (the content behind a version id may have
  // changed, devices must re-evaluate).
  sequence = computeNextSequence(existing);
}

let keyDir;
let bundleDir;
try {
  // Decode the base64 PEM private key into a locked-down temp file: the CLI
  // takes a key path, and base64 keeps the multi-line PEM to a single env
  // line. Written inside the try — in a private, unpredictable mkdtemp dir —
  // so the finally always wipes it, whatever fails below.
  keyDir = mkdtempSync(join(tmpdir(), "ota-signing-"));
  const keyPath = join(keyDir, "private.pem");
  writeFileSync(
    keyPath,
    Buffer.from(
      requireEnv("MOBILE_OTA_SIGNING_PRIVATE_KEY_B64"),
      "base64",
    ).toString("utf8"),
    { mode: 0o600 },
  );

  // The config goes in before the zip is signed, so it is covered by the
  // signature. Into a copy: `dist` may still have to be served by the web app.
  bundleDir = mkdtempSync(join(tmpdir(), "ota-bundle-"));
  cpSync(dist, bundleDir, { recursive: true });
  writeMobileConfig(bundleDir, mobileConfig);

  // 1. Zip the bundle (index.html at the root) and get its plaintext sha256.
  const { checksum: plainChecksum } = capgo([
    "bundle",
    "zip",
    appId,
    "--path",
    bundleDir,
    "--name",
    zipName,
    "--key-v2",
    "--no-code-check",
    "--json",
  ]);

  // 2. Encrypt+sign. Emits the encrypted zip, the encrypted checksum and the
  //    ivSessionKey; the last two travel in the manifest for native verification.
  const { checksum, ivSessionKey } = capgo([
    "bundle",
    "encrypt",
    zipName,
    plainChecksum,
    "--key",
    keyPath,
    "--json",
  ]);

  // 3. Upload the *encrypted* zip under the channel (see the header comment:
  //    channels never share bundles).
  const body = readFileSync(encryptedZip);
  await client.send(
    new PutObjectCommand({
      Bucket: bucket,
      Key: channelBundleKey,
      Body: body,
      ContentType: "application/zip",
    }),
  );

  // Public base URL the device uses to reach the bucket — kept separate from the
  // S3 endpoint the script writes to. In dev the script uploads to
  // objectstorage:9000 (compose network) while the emulator reads the manifest
  // from localhost:8906 (adb reverse); in prod they are the CDN vs the bucket.
  const publicBaseUrl = requireEnv("MOBILE_OTA_PUBLIC_BASE_URL").replace(/\/+$/, "");
  const release = {
    version,
    url: `${publicBaseUrl}/channels/${channel}/bundles/${version}.zip`,
    checksum,
    sessionKey: ivSessionKey,
    publishedAt: new Date().toISOString(),
  };

  // 4. Archive the release metadata *before* moving the manifest: the encrypted
  //    checksum/sessionKey exist nowhere else once the manifest is overwritten,
  //    and rollback-ota.mjs needs them to re-point the channel. Writing in this
  //    order keeps a crash between the two harmless (manifest untouched).
  await writeRelease(
    { client, bucket },
    releaseKey(prefix, channel, version),
    release,
  );

  if (stageOnly) {
    console.log(
      `Staged signed OTA bundle ${version} (${body.length} bytes) to ` +
        `'${bucket}/${channelBundleKey}' (channel '${channel}'); manifest ` +
        "untouched until the release is promoted.",
    );
  } else {
    await writeManifest({ client, bucket }, channelManifestKey, {
      ...release,
      sequence,
    });

    console.log(
      `Published signed OTA bundle ${version} (${body.length} bytes, ` +
        `sequence ${sequence}) to '${bucket}/${channelBundleKey}' and updated ` +
        `'${channelManifestKey}' (channel '${channel}').`,
    );
  }

  saveReleaseId();
} finally {
  for (const path of [zipName, encryptedZip]) {
    rmSync(path, { force: true });
  }
  for (const dir of [keyDir, bundleDir]) {
    if (dir) {
      rmSync(dir, { recursive: true, force: true });
    }
  }
}
