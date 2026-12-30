import { mobileConfigFromEnv, releaseId } from "./mobile-config.mjs";

const ENV = {
  NEXT_PUBLIC_API_ORIGIN: "https://messages.test",
  MOBILE_AUTH_SCHEME: "stmessages.test",
};

describe("mobileConfigFromEnv", () => {
  it("builds the config of the environment", () => {
    expect(mobileConfigFromEnv(ENV, { otaEnabled: true })).toEqual({
      apiOrigin: "https://messages.test",
      authScheme: "stmessages.test",
      otaEnabled: true,
    });
  });

  it("falls back to the scheme the native projects default to", () => {
    // The env files ship the variable empty, which must read as unset.
    const config = mobileConfigFromEnv({ ...ENV, MOBILE_AUTH_SCHEME: "" }, { otaEnabled: true });
    expect(config.authScheme).toBe("stmessages");
  });

  it("tolerates a trailing slash on the origin", () => {
    const config = mobileConfigFromEnv(
      { ...ENV, NEXT_PUBLIC_API_ORIGIN: "https://messages.test/" },
      { otaEnabled: true },
    );
    expect(config.apiOrigin).toBe("https://messages.test");
  });

  it.each([
    ["no origin", undefined],
    ["an empty origin", ""],
    ["a relative origin", "/api"],
    ["an origin with a path", "https://messages.test/app"],
    ["a cleartext origin", "http://messages.test"],
  ])("refuses %s", (_label, origin) => {
    expect(() =>
      mobileConfigFromEnv({ ...ENV, NEXT_PUBLIC_API_ORIGIN: origin }, { otaEnabled: true }),
    ).toThrow();
  });

  it("accepts a cleartext origin in a dev environment only", () => {
    const config = mobileConfigFromEnv(
      { NEXT_PUBLIC_API_ORIGIN: "http://localhost:8901", MOBILE_ALLOW_CLEARTEXT_FOR_DEV: "1" },
      { otaEnabled: false },
    );
    expect(config.apiOrigin).toBe("http://localhost:8901");
  });
});

describe("releaseId", () => {
  const config = mobileConfigFromEnv(ENV, { otaEnabled: true });

  it("is stable for a build and its config", () => {
    expect(releaseId("a1b2c3d4", config)).toMatch(/^a1b2c3d4\.[0-9a-f]{8}$/);
    expect(releaseId("a1b2c3d4", { ...config })).toBe(releaseId("a1b2c3d4", config));
  });

  it("changes with the config, so devices pick a fix made on the same build", () => {
    const fixed = { ...config, apiOrigin: "https://other.test" };
    expect(releaseId("a1b2c3d4", fixed)).not.toBe(releaseId("a1b2c3d4", config));
  });
});
