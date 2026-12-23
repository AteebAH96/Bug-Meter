import "dotenv/config";
import mongoose from "mongoose";
import { Project, Subscription } from "@bug-meter/data/models";

const mongoUri = process.env.MONGODB_URI;
if (!mongoUri) throw new Error("MONGODB_URI is required.");

mongoose.set("autoIndex", false);
await mongoose.connect(mongoUri);

try {
  const duplicateOwners = await Subscription.aggregate<{ _id: mongoose.Types.ObjectId; count: number }>([
    { $group: { _id: "$ownerId", count: { $sum: 1 } } },
    { $match: { count: { $gt: 1 } } },
  ]);

  for (const group of duplicateOwners) {
    const records = await Subscription.find({ ownerId: group._id }).sort({ updatedAt: -1, _id: -1 }).lean();
    const canonical = records[0];
    if (!canonical || records.length < 2) continue;

    const matchingPeriod = records.filter((record) => record.periodStart?.getTime() === canonical.periodStart?.getTime() && record.periodEnd?.getTime() === canonical.periodEnd?.getTime());
    const scansUsed = matchingPeriod.reduce((total, record) => total + (record.scansUsed ?? 0), 0);
    const activeScans = records.reduce((total, record) => total + (record.activeScans ?? 0), 0);
    const projectsUsed = await Project.countDocuments({ ownerId: group._id });

    await Subscription.updateOne({ _id: canonical._id }, { $set: { scansUsed, activeScans, projectsUsed } });
    await Subscription.deleteMany({ _id: { $in: records.slice(1).map((record) => record._id) } });
  }

  await Subscription.collection.createIndex({ ownerId: 1 }, { unique: true, name: "ownerId_unique" });
  const indexes = await Subscription.collection.indexes();
  if (indexes.some((index) => index.name === "ownerId_1" && !index.unique)) await Subscription.collection.dropIndex("ownerId_1");

  console.info("subscription_migration_complete", { duplicateOwnersMerged: duplicateOwners.length });
} finally {
  await mongoose.disconnect();
}
