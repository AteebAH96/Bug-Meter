import process from "node:process";
import { Redis } from "ioredis";
import { Queue } from "bullmq";

export const scanQueueName = "bug-meter-scans";
export type ScanJobData = { scanId: string; projectId: string; ownerId: string; url: string; type: "quick_public" | "full_public" | "logged_in" | "code"; passiveOnly: boolean; maxPages?: number; codeSource?: { kind: "zip"; storageKey: string } | { kind: "github"; repository: string; ref: string } };

export function createRedisConnection(url: string): Redis {
  return new Redis(url, { maxRetriesPerRequest: null, enableReadyCheck: true });
}

let queue: Queue<ScanJobData> | undefined;
export function getScanQueue(): Queue<ScanJobData> {
  if (queue) return queue;
  const redisUrl = process.env.REDIS_URL;
  if (!redisUrl) throw new Error("REDIS_URL is required to queue scans");
  queue = new Queue<ScanJobData>(scanQueueName, { connection: createRedisConnection(redisUrl), defaultJobOptions: {
    attempts: 3, backoff: { type: "exponential", delay: 1000 }, removeOnComplete: { age: 86400, count: 1000 }, removeOnFail: { age: 604800 },
  } });
  return queue;
}
