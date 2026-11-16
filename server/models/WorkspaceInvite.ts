import mongoose, { type Document, type Model, type Schema, type Types } from "mongoose";
import { randomBytes } from "node:crypto";

/**
 * Email invitations to a workspace (M8). The token is the redemption handle —
 * it is NOT an auth credential for anything beyond previewing/accepting the
 * invite itself. The invited user must authenticate with the matching email
 * address to redeem it.
 */
export type WorkspaceInviteStatus = "pending" | "accepted" | "revoked" | "expired";

export interface WorkspaceInviteDocument extends Document {
  workspaceId: Types.ObjectId;
  /** Lowercased at write time — matching is case-insensitive. */
  email: string;
  /** Role the member receives when they accept. Ownership is never invitable. */
  role: "admin" | "developer" | "viewer";
  /** url-safe opaque token (32 hex chars); unique index for O(1) lookup. */
  token: string;
  status: WorkspaceInviteStatus;
  invitedBy: Types.ObjectId;
  invitedAt: Date;
  expiresAt: Date;
  acceptedByUserId?: Types.ObjectId | null;
  acceptedAt?: Date | null;
  revokedAt?: Date | null;
  createdAt: Date;
  updatedAt: Date;
}

const workspaceInviteSchema: Schema<WorkspaceInviteDocument> = new mongoose.Schema(
  {
    workspaceId: { type: mongoose.Schema.Types.ObjectId, ref: "Workspace", required: true },
    email: {
      type: String,
      required: true,
      lowercase: true,
      trim: true,
      match: /^[^\s@]+@[^\s@]+\.[^\s@]+$/,
    },
    role: { type: String, enum: ["admin", "developer", "viewer"], required: true },
    token: { type: String, required: true },
    status: {
      type: String,
      enum: ["pending", "accepted", "revoked", "expired"],
      default: "pending",
    },
    invitedBy: { type: mongoose.Schema.Types.ObjectId, ref: "User", required: true },
    invitedAt: { type: Date, required: true },
    expiresAt: { type: Date, required: true },
    acceptedByUserId: { type: mongoose.Schema.Types.ObjectId, ref: "User", default: null },
    acceptedAt: { type: Date, default: null },
    revokedAt: { type: Date, default: null },
  },
  { timestamps: true },
);

workspaceInviteSchema.index({ workspaceId: 1, email: 1, status: 1 });
workspaceInviteSchema.index({ token: 1 }, { unique: true });
workspaceInviteSchema.index({ workspaceId: 1, status: 1, createdAt: -1 });

export function newInviteToken(): string {
  return randomBytes(16).toString("hex");
}

/** Invites live for one week — long enough to reach the inbox, short enough to expire. */
export const INVITE_TTL_DAYS = 7;

export const WorkspaceInvite: Model<WorkspaceInviteDocument> =
  (mongoose.models.WorkspaceInvite as Model<WorkspaceInviteDocument>) ||
  mongoose.model<WorkspaceInviteDocument>("WorkspaceInvite", workspaceInviteSchema);
