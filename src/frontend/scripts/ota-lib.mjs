// Shared S3 configuration for the mobile OTA publishing scripts. The bundles and
// the per-channel manifests live on a public bucket; publishing runs from the
// frontend toolchain (dev: `make ota-*` against RustFS; prod: CI against the
// target S3). Django is deliberately not involved — the OTA release is a
// frontend artifact.
import {
  GetObjectCommand,
  HeadObjectCommand,
  PutObjectCommand,
  S3Client,
} from "@aws-sdk/client-s3";

import { mobileConfigFromEnv, releaseId } from "./mobile-config.mjs";

/** Read a required env var or fail fast with a clear message. */
export const requireEnv = (name) => {
  const value = process.env[name];
  if (!value) {
    console.error(`Missing required environment variable: ${name}`);
    process.exit(1);
  }
  return value;
};

/**
 * Build the S3 client and the key layout shared by publish/bucket scripts.
 *
 * `MOBILE_OTA_S3_KEY_PREFIX` lets a shared bucket host several apps under a path
 * (e.g. `messages/mobileapp/`); it defaults to empty (dedicated bucket root).
 * It only affects the object *keys* — the public read URL is derived from
 * `MOBILE_OTA_PUBLIC_BASE_URL`, which the operator sets consistently with the prefix.
 */
export const otaConfig = () => {
  const rawPrefix = process.env.MOBILE_OTA_S3_KEY_PREFIX ?? "";
  const prefix =
    rawPrefix && !rawPrefix.endsWith("/") ? `${rawPrefix}/` : rawPrefix;
  return {
    bucket: requireEnv("MOBILE_OTA_S3_BUCKET"),
    prefix,
    client: new S3Client({
      endpoint: requireEnv("MOBILE_OTA_S3_ENDPOINT"),
      // RustFS (dev) and most S3-compatible stores need path-style addressing.
      forcePathStyle: true,
      region: process.env.MOBILE_OTA_S3_REGION || "us-east-1",
      credentials: {
        accessKeyId: requireEnv("MOBILE_OTA_S3_ACCESS_KEY"),
        secretAccessKey: requireEnv("MOBILE_OTA_S3_SECRET_KEY"),
      },
    }),
  };
};

/**
 * Validate a channel name so it stays safe as an S3 key segment and URL path.
 * Exits with a clear message on anything else.
 */
export const validateChannel = (channel) => {
  if (!/^[a-z0-9][a-z0-9._-]*$/.test(channel)) {
    console.error(
      `Invalid channel name '${channel}': lowercase letters, digits, ` +
        "'.', '_' and '-' only.",
    );
    process.exit(1);
  }
  return channel;
};

/**
 * Validate a version id so it stays safe as a local filename and S3 key
 * segment (it names the bundle zip). Exits with a clear message on anything
 * else — a `/` or `..` would escape the intended paths.
 */
export const validateVersion = (version) => {
  if (!/^[A-Za-z0-9][A-Za-z0-9._-]*$/.test(version)) {
    console.error(
      `Invalid version '${version}': must start with a letter or digit, ` +
        "then letters, digits, '.', '_' and '-' only.",
    );
    process.exit(1);
  }
  return version;
};

/**
 * What this environment publishes: the mobile config to ship and the id of the
 * release carrying it. Computed from the environment alone, so the job staging a
 * release and the one promoting it agree on the id without handing it over.
 *
 * The build id is the web build's own stamp, pinned to 8 characters like
 * `__SOURCE_VERSION__` (vite.config.ts), unless `--version` overrides it.
 *
 * @param {string | undefined} versionOption
 */
export const otaRelease = (versionOption) => {
  const buildId = validateVersion(
    versionOption ?? requireEnv("SOURCE_VERSION").slice(0, 8),
  );
  // The default scheme is right for a dev app only. Elsewhere a forgotten
  // variable ships a bundle that cannot log in, which nobody notices until a
  // session expires.
  if (!process.env.MOBILE_ALLOW_CLEARTEXT_FOR_DEV) {
    requireEnv("MOBILE_AUTH_SCHEME");
  }
  try {
    // Always enabled: a bundle saying otherwise would be the last one its
    // devices ever accept.
    const config = mobileConfigFromEnv(process.env, { otaEnabled: true });
    return { version: releaseId(buildId, config), config };
  } catch (error) {
    console.error(error.message);
    process.exit(1);
  }
};

/**
 * S3 key of a channel's manifest — the mutable pointer the apps poll. Each
 * channel is self-contained (its bundles live under `channels/<channel>/`
 * too): a bundle embeds the mobile config of its environment, so bundles are
 * never shared or copied across channels.
 */
export const manifestKey = (prefix, channel) => {
  return `${prefix}channels/${channel}/manifest.json`;
};

/**
 * S3 key of a release's immutable metadata, written at publish time. The
 * encrypted checksum and sessionKey of a version exist nowhere else once the
 * channel manifest moves on, so this file is what makes an already-published
 * bundle re-pointable by `rollback-ota.mjs`.
 */
export const releaseKey = (prefix, channel, version) => {
  return `${prefix}channels/${channel}/releases/${version}.json`;
};

/**
 * S3 key of a version's bundle zip under its channel.
 */
export const bundleKey = (prefix, channel, version) => {
  return `${prefix}channels/${channel}/bundles/${version}.zip`;
};

/**
 * Next value of the channel's monotonic release counter. Incremented on every
 * manifest write — publish, forced republish and rollback alike — so devices
 * can order releases independently of the build ids they point to (that is
 * what lets a rollback go "backward" in build terms).
 */
export const computeNextSequence = (existingManifest) => {
  const current = existingManifest?.sequence;
  return (Number.isInteger(current) && current > 0 ? current : 0) + 1;
};

/** Read and parse a JSON object, or return null when it does not exist. */
export const readJson = async ({ client, bucket }, key) => {
  try {
    const response = await client.send(
      new GetObjectCommand({ Bucket: bucket, Key: key }),
    );
    return JSON.parse(await response.Body.transformToString());
  } catch (error) {
    if (error?.name === "NoSuchKey" || error?.$metadata?.httpStatusCode === 404) {
      return null;
    }
    throw error;
  }
};

/** Whether an object exists. Any failure reads as "no". */
export const objectExists = async ({ client, bucket }, key) => {
  try {
    await client.send(new HeadObjectCommand({ Bucket: bucket, Key: key }));
    return true;
  } catch {
    return false;
  }
};

/** Write a channel manifest. */
export const writeManifest = async ({ client, bucket }, key, manifest) => {
  await client.send(
    new PutObjectCommand({
      Bucket: bucket,
      Key: key,
      Body: JSON.stringify(manifest),
      ContentType: "application/json",
      // Never let a CDN serve a stale manifest: it is the freshness signal.
      CacheControl: "no-cache",
    }),
  );
};

/** Write a release's immutable metadata (default caching is fine: it never changes). */
export const writeRelease = async ({ client, bucket }, key, release) => {
  await client.send(
    new PutObjectCommand({
      Bucket: bucket,
      Key: key,
      Body: JSON.stringify(release),
      ContentType: "application/json",
    }),
  );
};

/**
 * Point a channel at a release already in the bucket, under a higher `sequence`
 * so that every device follows, whichever way the build ids go. Shared by the
 * promotion of a staged release and by the rollback.
 *
 * Exits when the release is incomplete, returns null when the channel already
 * points at it.
 */
export const repointChannel = async (channel, version, extraFields = {}) => {
  const { client, bucket, prefix } = otaConfig();
  const env = { client, bucket };

  const release = await readJson(env, releaseKey(prefix, channel, version));
  if (!release) {
    console.error(
      `No release metadata for ${version} on channel '${channel}' ` +
        `('${releaseKey(prefix, channel, version)}' not found): it was never ` +
        "published there, or before releases were archived.",
    );
    process.exit(1);
  }

  // The zip is what devices will actually download: make sure it is there
  // before pointing the whole channel at it.
  if (!(await objectExists(env, bundleKey(prefix, channel, version)))) {
    console.error(
      `Bundle '${bundleKey(prefix, channel, version)}' is missing from ` +
        `'${bucket}': the release metadata points at nothing. Publish the ` +
        "version again.",
    );
    process.exit(1);
  }

  const existing = await readJson(env, manifestKey(prefix, channel));
  if (existing?.version === version) {
    console.warn(
      `Channel '${channel}' already points at ${version} ` +
        `(sequence ${existing.sequence ?? "none"}); nothing to do.`,
    );
    return null;
  }

  const manifest = {
    ...release,
    sequence: computeNextSequence(existing),
    ...extraFields,
  };
  await writeManifest(env, manifestKey(prefix, channel), manifest);
  return { sequence: manifest.sequence, previousVersion: existing?.version };
};
