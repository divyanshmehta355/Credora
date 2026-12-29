import { describe, expect, it } from "vitest";
import { formatBytes, generateSecret, getExpiryState } from "./types";
import { resolveServiceLogoKey } from "./components/ServiceLogo";

describe("Credora helper utilities", () => {
  it("resolves offline service logos from provider, URL host, or name", () => {
    expect(resolveServiceLogoKey("Neon", "", "")).toBe("neon");
    expect(resolveServiceLogoKey("", "https://console.neon.tech/app/projects", "")).toBe("neon");
    expect(resolveServiceLogoKey("", "", "Neon Prod Postgres")).toBe("neon");
    expect(resolveServiceLogoKey("", "https://github.com/org/repo", "")).toBe("github");
    expect(resolveServiceLogoKey("UnknownInternalApp", "", "")).toBeNull();
  });

  it("classifies expiry states accurately", () => {
    const past = new Date(Date.now() - 86400_000 * 5).toISOString().slice(0, 10);
    const soon = new Date(Date.now() + 86400_000 * 10).toISOString().slice(0, 10);
    const far = new Date(Date.now() + 86400_000 * 90).toISOString().slice(0, 10);

    expect(getExpiryState(null)).toBe("none");
    expect(getExpiryState(past)).toBe("expired");
    expect(getExpiryState(soon)).toBe("soon");
    expect(getExpiryState(far)).toBe("ok");
  });

  it("formats byte sizes cleanly", () => {
    expect(formatBytes(512)).toBe("512 B");
    expect(formatBytes(2048)).toBe("2.0 KB");
    expect(formatBytes(2 * 1024 * 1024)).toBe("2.00 MB");
  });

  it("generates CSPRNG secrets of requested length", () => {
    const s1 = generateSecret(32);
    const s2 = generateSecret(32);
    expect(s1).toHaveLength(32);
    expect(s1).not.toBe(s2);
  });
});
