vi.mock("@/features/native/platform", () => ({ isNativePlatform: () => true }));

describe("ThreadMessageBody", () => {
  it("does not read the API origin when its module loads", async () => {
    // In the native shell the origin comes from a file the bootstrap has yet to
    // read: a module-level read would throw and break the whole app.
    await expect(import("./thread-message-body")).resolves.toHaveProperty("default");
  });
});
