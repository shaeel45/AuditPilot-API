import { Router, type Request, type Response } from "express";
import { z } from "zod";
import { requireAuth } from "../../middleware/auth";
import { AppError } from "../../middleware/errorHandler";
import {
  listNotificationsForUser,
  markAllNotificationsRead,
  markNotificationRead,
} from "./service";

/** Personal notification inbox (M8) — nothing workspace-scoped here. */
export const notificationsRouter = Router();

const idSchema = z.string().regex(/^[a-f0-9]{24}$/i, "Invalid id");

notificationsRouter.get("/notifications", requireAuth, async (req: Request, res: Response) => {
  const userId = String(req.user!._id);
  const page = Number(req.query.page ?? 1);
  if (!Number.isInteger(page) || page < 1 || page > 1000) {
    throw AppError.badRequest("Invalid page");
  }
  return res.json(await listNotificationsForUser({ userId, page }));
});

notificationsRouter.post(
  "/notifications/:id/read",
  requireAuth,
  async (req: Request, res: Response) => {
    const id = String(req.params.id ?? "");
    if (!idSchema.safeParse(id).success) {
      throw AppError.badRequest("Invalid notification id");
    }
    await markNotificationRead(String(req.user!._id), id);
    return res.status(204).send();
  },
);

notificationsRouter.post("/notifications/read-all", requireAuth, async (req, res) => {
  const modified = await markAllNotificationsRead(String(req.user!._id));
  return res.json({ markedRead: modified });
});
