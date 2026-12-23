import { describe, expect, it } from "vitest";
import { decryptCredential, encryptCredential } from "./credentials.js";

const key = Buffer.from("a-secure-32-byte-key-for-fixture!!").subarray(0, 32).toString("base64");

describe("encrypted test credentials", () => {
  it("round trips with AES-256-GCM and rejects tampering or wrong keys", () => {
    const encrypted = encryptCredential(JSON.stringify({ username: "test-user", password: "test-secret" }), key);
    expect(encrypted.ciphertext).not.toContain("test-secret");
    expect(decryptCredential(encrypted, key)).toBe(JSON.stringify({ username: "test-user", password: "test-secret" }));
    expect(() => decryptCredential(encrypted, Buffer.alloc(32, 3).toString("base64"))).toThrow("credential_decryption_failed");
    expect(() => decryptCredential({ ...encrypted, authTag: Buffer.alloc(16).toString("base64") }, key)).toThrow("credential_decryption_failed");
  });
});
