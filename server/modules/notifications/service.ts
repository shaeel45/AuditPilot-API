import { Notification, type NotificationDocument } from "../../models/Notification";
import { logger } from "../../config/logger";

/**
 * User notifications (M8). Writes are fire-and-forget — notification failures
 * never break the primary flow. NEVER include secrets or code content.
 */
export interface CreateNotificationInput {
  userId: string;
  workspaceId?: string | null;
  type: string;
  title: string;
  body?: string;
  meta?: Record<string, unknown>;
}

export function createNotification(input: CreateNotificationInput): void {
  try {
    Notification.create({
      userId: input.userId,
      workspaceId: input.workspaceId ?? null,
      type: input.type,
      title: input.title,
      body: input.body ?? "",
      meta: input.meta ?? {},
    }).catch(err => {
      logger.warn(
        { err: err instanceof Error ? err.message : String(err) },
        "notification write failed",
      );
    });
  } catch (err) {
    logger.warn(
      { err: err instanceof Error ? err.message : String(err) },
      "notification construction failed",
    );
  }
}

export interface NotificationsPage {
  notifications: Array<{
    id: string;
    type: string;
    title: string;
    body: string;
    workspaceId: string | null;
    read: boolean;
    createdAt: Date;
    meta: Record<string, unknown>;
  }>;
  unreadCount: number;
  page: number;
  hasNext: boolean;
}

const PAGE_SIZE = 25;
const MAX_PAGE = 20;

export async function listNotificationsForUser(params: {
  userId: string;
  page?: number;
}): Promise<NotificationsPage> {
  const page = Math.min(Math.max(params.page ?? 1, 1), MAX_PAGE);
  const filter = { userId: params.userId };

  const [rows, unreadCount] = await Promise.all([
    Notification.find(filter).sort({ createdAt: -1 }).skip((page - 1) * PAGE_SIZE).limit(PAGE_SIZE + 1).lean(),
    Notification.countDocuments({ userId: params.userId, readAt: null }),
  ]);
  const typed = rows as unknown as NotificationDocument[];
  const hasNext = typed.length > PAGE_SIZE;

  return {
    notifications: typed.slice(0, PAGE_SIZE).map(n => ({
      id: String(n._id),
      type: n.type,
      title: n.title,
      body: n.body,
      workspaceId: n.workspaceId ? String(n.workspaceId) : null,
      read: Boolean(n.readAt),
      createdAt: n.createdAt,
      meta: (n.meta ?? {}) as Record<string, unknown>,
    })),
    unreadCount,
    page,
    hasNext,
  };
}

export async function markNotificationRead(userId: string, notificationId: string): Promise<void> {
  const row = await Notification.findOne({ _id: notificationId, userId });
  if (!row) return; // foreign id — silently no-op (non-enumerable)
  if (!row.readAt) {
    row.readAt = new Date();
    await row.save();
  }
}

export async function markAllNotificationsRead(userId: string): Promise<number> {
  const result = await Notification.updateMany(
    { userId, readAt: null },
    { $set: { readAt: new Date() } },
  );
  return result.modifiedCount ?? 0;
}
