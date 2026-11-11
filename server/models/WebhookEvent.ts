import mongoose, { type Document, type Model, type Schema, type Types } from "mongoose";

export type WebhookEventStatus = "received" | "processing" | "processed" | "failed" | "dead";

/**
 * Webhook event ledger (M3) — one row per provider delivery.
 * - `deliveryId` is the idempotency key: a replayed delivery never enqueues
 *   a second job (target-architecture §4).
 * - The raw payload is persisted for replay/forensics.
 * - 30-day TTL per database-design.md — enough for replay forensics.
 */
export interface WebhookEventDocument extends Document<Types.ObjectId> {
  provider: "github" | "bitbucket";
  deliveryId: string;
  /** Raw event name from the provider header, e.g. "pull_request". */
  event: string;
  /** Provider action field, e.g. "synchronize". */
  action?: string | null;
  /** Normalized event type, e.g. "pr.updated". */
  type: string;
  repositoryExternalId: string | null;
  /** Event-specific external id (installation id, check suite id…). */
  externalId: string | null;
  payload: unknown;
  status: WebhookEventStatus;
  attempts: number;
  maxAttempts: number;
  lastError?: { message: string } | null;
  processedJobId?: Types.ObjectId | null;
  receivedAt: Date;
  processedAt?: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

const webhookEventSchema: Schema<WebhookEventDocument> = new mongoose.Schema(
  {
    provider: { type: String, enum: ["github", "bitbucket"], required: true },
    deliveryId: { type: String, required: true },
    event: { type: String, required: true },
    action: { type: String, default: null },
    type: { type: String, required: true },
    repositoryExternalId: { type: String, default: null },
    externalId: { type: String, default: null },
    payload: { type: mongoose.Schema.Types.Mixed, required: true },
    status: { type: String, enum: ["received", "processing", "processed", "failed", "dead"], default: "received" },
    attempts: { type: Number, default: 0 },
    maxAttempts: { type: Number, default: 3 },
    lastError: { type: { message: String } as unknown, default: null },
    processedJobId: { type: mongoose.Schema.Types.ObjectId, ref: "Job", default: null },
    receivedAt: { type: Date, default: Date.now },
    processedAt: { type: Date, default: null },
  },
  { timestamps: true },
);

// Idempotency key — a replayed delivery updates this row instead of creating one.
webhookEventSchema.index({ provider: 1, deliveryId: 1 }, { unique: true });
// Operator views: failures first, newest first.
webhookEventSchema.index({ status: 1, receivedAt: -1 });
// 30-day TTL (database-design.md).
webhookEventSchema.index({ receivedAt: 1 }, { expireAfterSeconds: 30 * 24 * 60 * 60 });

export const WebhookEvent: Model<WebhookEventDocument> =
  (mongoose.models.WebhookEvent as Model<WebhookEventDocument>) ||
  mongoose.model<WebhookEventDocument>("WebhookEvent", webhookEventSchema);
