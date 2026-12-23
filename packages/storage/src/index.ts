import { CreateBucketCommand, DeleteObjectCommand, GetObjectCommand, HeadBucketCommand, PutObjectCommand, S3Client } from "@aws-sdk/client-s3";
import { Buffer } from "node:buffer";
import { randomUUID } from "node:crypto";

export type StorageConfig = { endpoint?: string; region?: string; bucket: string; accessKeyId: string; secretAccessKey: string; forcePathStyle: boolean };

export class PrivateEvidenceStorage {
  private readonly client: S3Client;
  private ready?: Promise<void>;
  constructor(private readonly config: StorageConfig) {
    this.client = new S3Client({
      ...(config.endpoint ? { endpoint: config.endpoint } : {}),
      region: config.region ?? "us-east-1", forcePathStyle: config.forcePathStyle,
      credentials: { accessKeyId: config.accessKeyId, secretAccessKey: config.secretAccessKey },
    });
  }

  async putEvidence(ownerId: string, scanId: string, bytes: Buffer, contentType: string): Promise<string> {
    await (this.ready ??= this.ensureBucket());
    const key = `evidence/${ownerId}/${scanId}/${randomUUID()}`;
    await this.client.send(new PutObjectCommand({ Bucket: this.config.bucket, Key: key, Body: bytes, ContentType: contentType, ServerSideEncryption: "AES256", Metadata: { visibility: "private" } }));
    return key;
  }

  async putSource(ownerId: string, scanId: string, bytes: Buffer): Promise<string> {
    await (this.ready ??= this.ensureBucket());
    const key = `source/${ownerId}/${scanId}/${randomUUID()}`;
    await this.client.send(new PutObjectCommand({ Bucket: this.config.bucket, Key: key, Body: bytes, ContentType: "application/zip", ServerSideEncryption: "AES256", Metadata: { visibility: "private", retention: "delete-after-scan" } }));
    return key;
  }

  async getSource(storageKey: string, maxBytes = 8_000_000): Promise<Buffer> {
    if (!storageKey.startsWith("source/")) throw new Error("source_key_invalid");
    const object = await this.client.send(new GetObjectCommand({ Bucket: this.config.bucket, Key: storageKey }));
    if (!object.Body) throw new Error("source_unavailable");
    const bytes = Buffer.from(await object.Body.transformToByteArray());
    if (bytes.length > maxBytes) throw new Error("source_too_large");
    return bytes;
  }

  async deleteSource(storageKey: string): Promise<void> {
    if (!storageKey.startsWith("source/")) throw new Error("source_key_invalid");
    await this.client.send(new DeleteObjectCommand({ Bucket: this.config.bucket, Key: storageKey }));
  }

  async getEvidence(storageKey: string, maxBytes = 6_000_000): Promise<{ bytes: Buffer; contentType: string }> {
    const object = await this.client.send(new GetObjectCommand({ Bucket: this.config.bucket, Key: storageKey }));
    if (!object.Body) throw new Error("evidence_unavailable");
    const bytes = Buffer.from(await object.Body.transformToByteArray());
    if (bytes.length > maxBytes) throw new Error("evidence_too_large");
    return { bytes, contentType: object.ContentType ?? "application/octet-stream" };
  }

  async close(): Promise<void> { this.client.destroy(); }

  private async ensureBucket(): Promise<void> {
    try { await this.client.send(new HeadBucketCommand({ Bucket: this.config.bucket })); }
    catch { await this.client.send(new CreateBucketCommand({ Bucket: this.config.bucket })); }
  }
}
