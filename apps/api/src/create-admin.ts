import dotenv from "dotenv";
import { fileURLToPath } from "node:url";
import process from "node:process";
import { resolve } from "node:path";
import argon2 from "argon2";
import mongoose from "mongoose";
import { emailSchema, passwordSchema } from "@bug-meter/shared";
import { User } from "@bug-meter/data/models";

// pnpm runs this script with apps/api as the working directory. Load the
// workspace-root .env explicitly so setup works from the documented command.
dotenv.config({ path: resolve(fileURLToPath(new URL("../../../", import.meta.url)), ".env") });

const rawEmail = process.env.ADMIN_EMAIL?.trim();
if (!rawEmail) throw new Error("ADMIN_EMAIL is required. Set it in the current PowerShell session before running this command.");
const rawPassword = process.env.ADMIN_PASSWORD;
if (!rawPassword) throw new Error("ADMIN_PASSWORD is required. Set it in the current PowerShell session before running this command.");
const email = emailSchema.parse(rawEmail);
const password = passwordSchema.parse(rawPassword);
delete process.env.ADMIN_PASSWORD;
const mongoUri = process.env.MONGODB_URI;
if (!mongoUri) throw new Error("MONGODB_URI is required.");

await mongoose.connect(mongoUri);
try {
  if (await User.exists({ role: "admin" })) throw new Error("An admin account already exists; the one-time bootstrap command is disabled.");
  const passwordHash = await argon2.hash(password, { type: argon2.argon2id });
  const user = await User.findOne({ email });
  if (user) { user.passwordHash = passwordHash; user.role = "admin"; user.status = "active"; await user.save(); }
  else await User.create({ email, passwordHash, role: "admin", status: "active" });
  console.info("initial_admin_created", email);
} finally { await mongoose.disconnect(); }
