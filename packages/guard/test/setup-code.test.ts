import { describe, expect, it } from "vitest";
import { redeemSetupCode } from "../src/cloud";

const CODE = `css_${"a".repeat(43)}`;
const KEY = `csk_${"b".repeat(43)}`;
const reply = (status: number, body: unknown) => (async () => new Response(JSON.stringify(body), { status })) as unknown as typeof fetch;

describe("login --setup", () => {
  it("trades a setup code for a key at the dashboard", async () => {
    let seen: { url: string; body: { code: string; machine: string } } | null = null;
    const f = (async (url: string, init: RequestInit) => {
      seen = { url, body: JSON.parse(String(init.body)) };
      return new Response(JSON.stringify({ key: KEY }), { status: 200 });
    }) as unknown as typeof fetch;
    expect(await redeemSetupCode("https://countersign.cv/", CODE, { fetchImpl: f })).toBe(KEY);
    expect(seen!.url).toBe("https://countersign.cv/api/v1/setup/redeem");
    expect(seen!.body.code).toBe(CODE);
    expect(seen!.body.machine).not.toMatch(/\.guard$/);
  });
  it("passes on the dashboard's reason when the code is spent", async () => {
    await expect(redeemSetupCode("https://countersign.cv", CODE, { fetchImpl: reply(410, { error: "This setup code was already used" }) })).rejects.toThrow("already used");
  });
  it("refuses anything that isn't a key", async () => {
    await expect(redeemSetupCode("https://countersign.cv", CODE, { fetchImpl: reply(200, { key: "nope" }) })).rejects.toThrow();
  });
  it("refuses plain http dashboards except on this machine", async () => {
    await expect(redeemSetupCode("http://evil.example", CODE, { fetchImpl: reply(200, { key: KEY }) })).rejects.toThrow("https");
    expect(await redeemSetupCode("http://localhost:3000", CODE, { fetchImpl: reply(200, { key: KEY }) })).toBe(KEY);
  });
  it("refuses a malformed code before sending anything", async () => {
    await expect(redeemSetupCode("https://countersign.cv", "csk_notacode", { fetchImpl: reply(200, { key: KEY }) })).rejects.toThrow("setup code");
  });
});
