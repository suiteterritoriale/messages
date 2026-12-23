const CONFIG = {
  apiOrigin: "https://messages.test",
  authScheme: "stmessages.test",
  otaEnabled: true,
};

const loadModule = async (response: Response) => {
  vi.resetModules();
  const fetchMock = vi.fn().mockImplementation(async () => response.clone());
  vi.stubGlobal("fetch", fetchMock);
  return { ...(await import("./mobile-config")), fetchMock };
};

afterEach(() => {
  vi.unstubAllGlobals();
});

describe("loadMobileConfig", () => {
  it("reads the file of the running bundle once, bypassing the cache", async () => {
    const { loadMobileConfig, getMobileConfig, fetchMock } = await loadModule(
      Response.json(CONFIG),
    );

    await Promise.all([loadMobileConfig(), loadMobileConfig()]);

    expect(getMobileConfig()).toEqual(CONFIG);
    // Filtered: i18n may load its translations at any time.
    const calls = fetchMock.mock.calls.filter(([url]) => url === "/mobile-config.json");
    expect(calls).toEqual([["/mobile-config.json", { cache: "no-store" }]]);
  });

  it.each([
    ["is missing", () => new Response("", { status: 404 })],
    ["is not JSON", () => new Response("<!DOCTYPE html>")],
    ["has no API origin", () => Response.json({ ...CONFIG, apiOrigin: undefined })],
    ["has a relative API origin", () => Response.json({ ...CONFIG, apiOrigin: "/api" })],
    ["has a path in its API origin", () => Response.json({ ...CONFIG, apiOrigin: "https://messages.test/" })],
    ["has an unroutable scheme", () => Response.json({ ...CONFIG, authScheme: "StMessages" })],
    ["does not tell whether OTA is enabled", () => Response.json({ ...CONFIG, otaEnabled: undefined })],
    ["is null", () => Response.json(null)],
  ])("rejects when the file %s", async (_label, buildResponse) => {
    const { loadMobileConfig, getMobileConfig } = await loadModule(buildResponse());

    await expect(loadMobileConfig()).rejects.toThrow();
    expect(() => getMobileConfig()).toThrow();
  });
});

describe("getMobileConfig", () => {
  it("throws instead of returning nothing before the config is loaded", async () => {
    const { getMobileConfig } = await loadModule(Response.json(CONFIG));
    expect(() => getMobileConfig()).toThrow("before the bootstrap loaded it");
  });
});
