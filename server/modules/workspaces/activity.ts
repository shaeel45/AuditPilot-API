import { WorkspaceActivity, type WorkspaceActivityDocument } from "../../models/WorkspaceActivity";
import { logger } from "../../config/logger";

/**
 * Workspace activity feed (M8). Writes are fire-and-forget exactly like
 * recordAuditLog: activity must never block or break the primary flow.
 * NEVER include secrets, code content or tokens in `meta`.
 */
export interface WorkspaceActivityEntry {
  action: string; // e.g. "member.joined", "finding.assigned", "fix.pr_linked"
  targetType?: string;
  targetId?: string;
  meta?: Record<string, unknown>;
}

export function recordWorkspaceActivity(input: {
  workspaceId: string;
  actorUserId?: string | null;
} & WorkspaceActivityEntry): void {
  if (!input.workspaceId) {
    logger.warn({ action: input.action }, "workspace activity dropped — no workspaceId");
    return;
  }
  try {
    WorkspaceActivity.create({
      workspaceId: input.workspaceId,
      actorUserId: input.actorUserId ?? null,
      action: input.action,
      targetType: input.targetType ?? null,
      targetId: input.targetId ?? null,
      meta: input.meta ?? {},
    }).catch(err => {
      logger.warn(
        { err: err instanceof Error ? err.message : String(err) },
        "workspace activity write failed",
      );
    });
  } catch (err) {
    logger.warn(
      { err: err instanceof Error ? err.message : String(err) },
      "workspace activity construction failed",
    );
  }
}

export interface ActivityPage {
  activity: Array<{
    id: string;
    action: string;
    actor: { id: string; username: string; avatarUrl: string | null } | null;
    targetType: string | null;
    targetId: string | null;
    meta: Record<string, unknown>;
    createdAt: Date;
  }>;
  page: number;
  hasNext: boolean;
}

const PAGE_SIZE = 25;
const MAX_PAGE = 20;

/**
 * Viewer+ paged feed, newest first. Actor identity is populated for display;
 * a null actor means the event happened without a workspace member acting
 * (e.g. a webhook-driven audit completing).
 */
export async function listWorkspaceActivity(params: {
  workspaceId: string;
  page?: number;
}): Promise<ActivityPage> {
  const page = Math.min(Math.max(params.page ?? 1, 1), MAX_PAGE);
  const rows = (await WorkspaceActivity.find({ workspaceId: params.workspaceId })
    .sort({ createdAt: -1 })
    .skip((page - 1) * PAGE_SIZE)
    .limit(PAGE_SIZE + 1)
    .populate("actorUserId", "username avatarUrl")
    .lean()) as unknown as Array<
    WorkspaceActivityDocument & {
      actorUserId: { _id: unknown; username: string; avatarUrl?: string | null } | null;
    }
  >;

  const hasNext = rows.length > PAGE_SIZE;
  return {
    activity: rows.slice(0, PAGE_SIZE).map(row => {
      const actor = row.actorUserId;
      return {
        id: String(row._id),
        action: row.action,
        actor: actor
          ? {
              id: String(actor._id),
              username: actor.username,
              avatarUrl: actor.avatarUrl ?? null,
            }
          : null,
        targetType: row.targetType ?? null,
        targetId: row.targetId ?? null,
        meta: (row.meta ?? {}) as Record<string, unknown>,
        createdAt: row.createdAt,
      };
    }),
    page,
    hasNext,
  };
}
