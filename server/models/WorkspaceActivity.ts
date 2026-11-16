import mongoose, { type Document, type Model, type Schema, type Types } from "mongoose";

/**
 * Workspace-scoped activity feed (M8). Written by services when something
 * meaningfully happens inside a workspace: membership changes, invitations,
 * finding assignments, fix PRs landing, audits completing. Entries are small,
 * non-sensitive metadata only — never code content, never tokens.
 */
export interface WorkspaceActivityDocument extends Document {
  workspaceId: Types.ObjectId;
  actorUserId?: Types.ObjectId | null;
  /** machine-readable action key, e.g. "member.joined", "finding.assigned" */
  action: string;
  targetType?: string | null;
  targetId?: string | null;
  meta: Record<string, unknown>;
  createdAt: Date;
}

const workspaceActivitySchema: Schema<WorkspaceActivityDocument> = new mongoose.Schema(
  {
    workspaceId: {
      type: mongoose.Schema.Types.ObjectId,
      ref: "Workspace",
      required: true,
      index: true,
    },
    actorUserId: { type: mongoose.Schema.Types.ObjectId, ref: "User", default: null },
    action: { type: String, required: true },
    targetType: { type: String, default: null },
    targetId: { type: String, default: null },
    meta: { type: mongoose.Schema.Types.Mixed, default: {} },
  },
  { timestamps: { createdAt: true, updatedAt: false } },
);

workspaceActivitySchema.index({ workspaceId: 1, createdAt: -1 });
/** Same retention contract as AuditLog: 180 days. */
workspaceActivitySchema.index(
  { createdAt: 1 },
  { expireAfterSeconds: 60 * 60 * 24 * 180 },
);

export const WorkspaceActivity: Model<WorkspaceActivityDocument> =
  (mongoose.models.WorkspaceActivity as Model<WorkspaceActivityDocument>) ||
  mongoose.model<WorkspaceActivityDocument>("WorkspaceActivity", workspaceActivitySchema);
