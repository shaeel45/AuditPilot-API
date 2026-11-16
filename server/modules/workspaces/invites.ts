import { WorkspaceInvite, INVITE_TTL_DAYS, newInviteToken, type WorkspaceInviteDocument } from "../../models/WorkspaceInvite";
import { WorkspaceMember, type WorkspaceRole } from "../../models/WorkspaceMember";
import { AppError } from "../../middleware/errorHandler";

/**
 * Workspace invitations (M8). The invitee is identified by email — they do
 * NOT need to exist as a user yet. Redemption happens by token, and only
 * from an authenticated user whose GitHub email matches the invite email
 * (case-insensitive).
 */

const EMAIL_RE = /^[^\s@]+@[^\s@]+\.[^\s@]+$/;
export const INVITABLE_ROLES: readonly WorkspaceRole[] = ["admin", "developer", "viewer"];

export async function createInvite(input: {
  workspaceId: string;
  email: string;
  role: WorkspaceRole;
  invitedByUserId: string;
}): Promise<WorkspaceInviteDocument> {
  const email = input.email.trim().toLowerCase();
  if (!EMAIL_RE.test(email)) {
    throw AppError.badRequest("A valid email address is required");
  }
  if (input.role === "owner") {
    throw AppError.badRequest("Ownership is transferred, never granted via an invitation");
  }
  if (!INVITABLE_ROLES.includes(input.role)) {
    throw AppError.badRequest("Invitations can grant admin, developer or viewer");
  }

  // A pending invite for the same address stays unique — resend means revoke
  // the old one first (the UI exposes that path).
  const pending = await WorkspaceInvite.findOne({
    workspaceId: input.workspaceId,
    email,
    status: "pending",
  });
  if (pending) {
    throw AppError.conflict(`${email} already has a pending invitation`);
  }

  const now = new Date();
  return WorkspaceInvite.create({
    workspaceId: input.workspaceId,
    email,
    role: input.role,
    token: newInviteToken(),
    status: "pending",
    invitedBy: input.invitedByUserId,
    invitedAt: now,
    expiresAt: new Date(now.getTime() + INVITE_TTL_DAYS * 86_400_000),
  });
}

export async function listInvites(workspaceId: string): Promise<WorkspaceInviteDocument[]> {
  return WorkspaceInvite.find({ workspaceId }).sort({ createdAt: -1 }).limit(100);
}

export async function revokeInvite(workspaceId: string, inviteId: string): Promise<void> {
  const invite = await WorkspaceInvite.findOne({ _id: inviteId, workspaceId });
  if (!invite) throw AppError.notFound("Invitation not found");
  if (invite.status !== "pending") {
    throw AppError.conflict(`Invitation is already ${invite.status}`);
  }
  invite.status = "revoked";
  invite.revokedAt = new Date();
  await invite.save();
}

export interface InvitePreview {
  token: string;
  workspaceId: string;
  email: string;
  role: WorkspaceRole;
  status: WorkspaceInviteStatus;
  expiresAt: Date;
}

/** Public preview — safe to expose without auth (token knowledge IS the claim). */
export async function previewInvite(token: string): Promise<InvitePreview> {
  const invite = await WorkspaceInvite.findOne({ token });
  if (!invite) throw AppError.notFound("Invitation not found");
  return {
    token,
    workspaceId: String(invite.workspaceId),
    email: invite.email,
    role: invite.role as WorkspaceRole,
    status: invite.status,
    expiresAt: invite.expiresAt,
  };
}

export interface AcceptInviteResult {
  invite: WorkspaceInviteDocument;
  membership: { id: string; role: WorkspaceRole; status: string };
  /** True when an existing non-member row (e.g. invited, suspended) was reactivated. */
  reactivated: boolean;
}

/**
 * Redeem an invite as an authenticated user. The user's account email must
 * match the invite email — we never attach arbitrary workspace memberships
 * to an account that did not prove control of the invited address.
 */
export async function acceptInvite(input: {
  token: string;
  user: { _id: unknown; email?: string | null };
}): Promise<AcceptInviteResult> {
  const invite = await WorkspaceInvite.findOne({ token: input.token });
  if (!invite) throw AppError.notFound("Invitation not found");

  if (invite.status === "accepted") {
    throw AppError.conflict("This invitation has already been accepted");
  }
  if (invite.status === "revoked") {
    throw AppError.conflict("This invitation was revoked");
  }
  if (invite.expiresAt.getTime() < Date.now()) {
    invite.status = "expired";
    await invite.save();
    throw AppError.conflict("This invitation has expired");
  }

  const userEmail = (input.user.email ?? "").trim().toLowerCase();
  if (!userEmail) {
    throw AppError.badRequest(
      "Your GitHub account does not expose a verified email — add one and reconnect",
    );
  }
  if (userEmail !== invite.email) {
    throw AppError.forbidden("This invitation was sent to a different email address");
  }

  const userId = String(input.user._id);
  const existing = await WorkspaceMember.findOne({
    workspaceId: invite.workspaceId,
    userId,
  });

  let reactivated = false;
  if (existing) {
    if (existing.status === "active") {
      // Already a member — burn the invite so it cannot be replayed.
      invite.status = "accepted";
      invite.acceptedByUserId = input.user._id as never;
      invite.acceptedAt = new Date();
      await invite.save();
      return {
        invite,
        membership: { id: String(existing._id), role: existing.role as WorkspaceRole, status: existing.status },
        reactivated: false,
      };
    }
    // invited/suspended row — reactivate at the invite's role (admins explicitly
    // change roles; the accepted invite is the actor here).
    existing.role = invite.role as WorkspaceRole;
    existing.status = "active";
    existing.joinedAt = new Date();
    await existing.save();
    reactivated = true;
  } else {
    await WorkspaceMember.create({
      workspaceId: invite.workspaceId,
      userId,
      role: invite.role,
      status: "active",
      invitedBy: invite.invitedBy,
      invitedAt: invite.invitedAt,
      joinedAt: new Date(),
    });
  }

  invite.status = "accepted";
  invite.acceptedByUserId = input.user._id as never;
  invite.acceptedAt = new Date();
  await invite.save();

  return {
    invite,
    membership: await WorkspaceMember.findOne({
      workspaceId: invite.workspaceId,
      userId,
    }).then(m => ({
      id: String(m!._id),
      role: m!.role as WorkspaceRole,
      status: m!.status,
    })),
    reactivated,
  };
}
