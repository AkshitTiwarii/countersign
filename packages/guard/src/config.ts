/**
 * Guard settings in ~/.countersign/config.json, written by `countersign-guard login` and `countersign-guard phone`.
 * Everything works without this file. It only adds the optional extras: an API key for the dashboard,
 * and approvals on your phone.
 */
import { existsSync, mkdirSync, readFileSync, writeFileSync } from "node:fs";
import { join } from "node:path";
import { guardHome } from "./guard";

export type GuardConfig = {
  /** Countersign dashboard: decision metadata (never arguments or file contents) goes here. */
  cloud?: { url: string; key: string };
  /** Phone approvals through ntfy (https://ntfy.sh or your own server). */
  phone?: { server: string; topic: string; reply: string; wait_seconds: number; token?: string; send_details?: boolean };
  /** false turns off the "got this wrong?" link on blocks and asks. */
  report_link?: boolean;
};

const file = () => join(guardHome(), "config.json");

export function readConfig(): GuardConfig {
  try {
    return JSON.parse(readFileSync(file(), "utf8")) as GuardConfig;
  } catch {
    return {};
  }
}

export function writeConfig(c: GuardConfig) {
  mkdirSync(guardHome(), { recursive: true });
  writeFileSync(file(), `${JSON.stringify(c, null, 2)}\n`, { mode: 0o600 });
}

export const hasConfig = () => existsSync(file());

/** Env overrides, so CI and containers can configure the guard without a file. */
export function effectiveConfig(): GuardConfig {
  const c = readConfig();
  // No default URL on purpose: a key must only ever go to a dashboard the user named.
  const url = process.env.COUNTERSIGN_CLOUD_URL || c.cloud?.url;
  if (process.env.COUNTERSIGN_CLOUD_KEY && url) c.cloud = { url, key: process.env.COUNTERSIGN_CLOUD_KEY };
  if (process.env.COUNTERSIGN_PHONE === "off") delete c.phone;
  return c;
}
