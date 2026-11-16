import mongoose, { type Document, type Model, type Schema, type Types } from "mongoose";

/**
 * Per-user notification rows (M8). Written when an event targets a specific
 * person: an invite they sent was accepted, a finding was assigned to them.
 * Read state lives on the row (readAt); no delivery channel yet — the SPA
 * polls the bell endpoint.
 */
export interface NotificationDocument extends Document {
  userId: Types.ObjectId;
  workspaceId?: Types.ObjectId | null;
  /** machine-readable type key, e.g. "invite.accepted", "finding.assigned" */
  type: string;
  title: string;
  body: string;
  meta: Record<string, unknown>;
  readAt?: Date | null;
  createdAt: Date;
}

const notificationSchema: Schema<NotificationDocument> = new mongoose.Schema(
  {
    userId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "User",
      required: true,
      index: true,
    },
    workspaceId: { type: mongoose.Schema.Types.ObjectId, ref: "Workspace", default: null },
    type: { type: String, required: true },
    title: { type: String, required: true },
    body: { type: String, default: "" },
    meta: { type: mongoose.Schema.Types.Mixed, default: {} },
    readAt: { type: Date, default: null },
  },
  { timestamps: { createdAt: true, updatedAt: false } },
);

notificationSchema.index({ userId: 1, createdAt: -1 });
notificationSchema.index({ userId: 1, readAt: 1 });
/** Unread rows are fetched repeatedly — keep a bounded inbox per user. */
notificationSchema.index(
  { createdAt: 1 },
  { expireAfterSeconds: 60 * 60 * 24 * 90 },
);

export const Notification: Model<NotificationDocument> =
  (mongoose.models.Notification as Model<NotificationDocument>) ||
  mongoose.model<NotificationDocument>("Notification", notificationSchema);
