import { createPrivateKey, createPublicKey, generateKeyPairSync, sign, verify, type KeyObject } from "node:crypto";
import { existsSync, readFileSync, writeFileSync, chmodSync } from "node:fs";

/**
 * Ed25519 signing for audit checkpoints.
 *
 * A checkpoint is a signature over (server name, sequence number, chain head, time). Publishing
 * checkpoints somewhere the database admin can't edit (the control plane, a WORM bucket, a witness)
 * means a full rewrite of the audit chain is detectable, not just an edit of one record.
 */
const SPKI_PREFIX = Buffer.from("302a300506032b6570032100", "hex");

export function checkpointMessage(serverName: string, seq: number, head: string, ts: number) {
  return Buffer.from(`countersign-checkpoint/v1\n${serverName}\n${seq}\n${head}\n${ts}`, "utf8");
}

export class Signer {
  private constructor(
    private readonly key: KeyObject,
    readonly publicKeyRaw: string,
  ) {}

  /**
   * Load the key from COUNTERSIGN_SIGNING_KEY (base64 PKCS#8 DER), or from a key file,
   * generating one on first run (development). In production, inject it from a KMS or secret store.
   */
  static load(opts: { envKey?: string; file?: string }): Signer {
    let pkcs8: Buffer;
    if (opts.envKey) pkcs8 = Buffer.from(opts.envKey, "base64");
    else if (opts.file && existsSync(opts.file)) pkcs8 = Buffer.from(readFileSync(opts.file, "utf8").trim(), "base64");
    else {
      const { privateKey } = generateKeyPairSync("ed25519");
      pkcs8 = privateKey.export({ format: "der", type: "pkcs8" }) as Buffer;
      if (opts.file) {
        writeFileSync(opts.file, pkcs8.toString("base64"), { mode: 0o600 });
        try {
          chmodSync(opts.file, 0o600);
        } catch {
          /* Windows */
        }
      }
    }
    const key = createPrivateKey({ key: pkcs8, format: "der", type: "pkcs8" });
    const spki = createPublicKey(key).export({ format: "der", type: "spki" }) as Buffer;
    return new Signer(key, spki.subarray(SPKI_PREFIX.length).toString("base64"));
  }

  sign(msg: Buffer): string {
    return sign(null, msg, this.key).toString("base64");
  }
}

export function verifySignature(publicKeyRaw: string, msg: Buffer, signature: string): boolean {
  try {
    const pub = createPublicKey({ key: Buffer.concat([SPKI_PREFIX, Buffer.from(publicKeyRaw, "base64")]), format: "der", type: "spki" });
    return verify(null, msg, pub, Buffer.from(signature, "base64"));
  } catch {
    return false;
  }
}
