import { createCipheriv, createDecipheriv, randomBytes } from "node:crypto";

export type EncryptedCredential = { ciphertext: string; nonce: string; authTag: string };

function parseKey(encodedKey: string): Buffer {
  const key = Buffer.from(encodedKey, "base64");
  if (key.length !== 32 || key.toString("base64") !== encodedKey) throw new Error("credential_key_invalid");
  return key;
}

export function encryptCredential(plaintext: string, encodedKey: string): EncryptedCredential {
  const nonce = randomBytes(12);
  const cipher = createCipheriv("aes-256-gcm", parseKey(encodedKey), nonce);
  const ciphertext = Buffer.concat([cipher.update(plaintext, "utf8"), cipher.final()]);
  return { ciphertext: ciphertext.toString("base64"), nonce: nonce.toString("base64"), authTag: cipher.getAuthTag().toString("base64") };
}

export function decryptCredential(value: EncryptedCredential, encodedKey: string): string {
  try {
    const nonce = Buffer.from(value.nonce, "base64");
    const authTag = Buffer.from(value.authTag, "base64");
    if (nonce.length !== 12 || authTag.length !== 16) throw new Error("invalid_ciphertext");
    const decipher = createDecipheriv("aes-256-gcm", parseKey(encodedKey), nonce);
    decipher.setAuthTag(authTag);
    return Buffer.concat([decipher.update(Buffer.from(value.ciphertext, "base64")), decipher.final()]).toString("utf8");
  } catch { throw new Error("credential_decryption_failed"); }
}
