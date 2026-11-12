import { Router, type Request, type Response } from "express";
import { z } from "zod";
import { requireAuth } from "../../middleware/auth";
import { resolveWorkspaceMember } from "../../middleware/workspace";
import { AppError } from "../../middleware/errorHandler";
import { paramOf } from "../../lib/params";
import { Repository } from "../../models/Repository";
import { compareAudits, getRepoHealth, listFindings, listRepoAudits } from "./service";

const idSchema = z.string().regex(/^[a-f0-9]{24}$/i, "Invalid id");

/**
 * Repository-scoped findings, audits, comparison and health (M4).
 * Read-only surfaces — every write happens inside the audit pipeline.
 * All endpoints require workspace membership (viewer+); foreign workspaces
 * answer 404 via resolveWorkspaceMember, mirroring the workspaces routes.
 */

export const findingsRouter = Router();

async function loadRepository(workspaceId: string, repoId: string) {
  if (!idSchema.safeParse(repoId).success) throw AppError.badRequest("Invalid repository id");
  const repository = await Repository.findOne({ _id: repoId, workspaceId });
  if (!repository) throw AppError.notFound("Repository not found");
  return repository;
}

const listQuery = z.object({
  status: z
    .enum(["all", "open", "in_progress", "fixed", "verified", "accepted_risk", "ignored", "reopened"])
    .optional(),
  severity: z.enum(["critical", "high", "medium", "low"]).optional(),
  limit: z.coerce.number().int().min(1).max(200).optional(),
  skip: z.coerce.number().int().min(0).optional(),
});

findingsRouter.get(
  "/workspaces/:workspaceId/repositories/:repoId/findings",
  requireAuth,
  resolveWorkspaceMember,
  async (req: Request, res: Response) => {
    const repository = await loadRepository(paramOf(req, "workspaceId"), paramOf(req, "repoId"));
    const query = listQuery.parse(req.query);
    const page = await listFindings({
      workspaceId: String(repository.workspaceId),
      repositoryId: String(repository._id),
      status: query.status ?? "all",
      severity: query.severity ?? null,
      limit: query.limit ?? 50,
      skip: query.skip ?? 0,
    });
    return res.json({
      repository: { id: String(repository._id), fullName: repository.ownerLabels.fullName, defaultBranch: repository.defaultBranch },
      ...page,
    });
  },
);

findingsRouter.get(
  "/workspaces/:workspaceId/repositories/:repoId/health",
  requireAuth,
  resolveWorkspaceMember,
  async (req: Request, res: Response) => {
    const repository = await loadRepository(paramOf(req, "workspaceId"), paramOf(req, "repoId"));
    return res.json({
      repository: { id: String(repository._id), fullName: repository.ownerLabels.fullName },
      ...(await getRepoHealth({ workspaceId: String(repository.workspaceId), repositoryId: String(repository._id) })),
    });
  },
);

findingsRouter.get(
  "/workspaces/:workspaceId/repositories/:repoId/audits",
  requireAuth,
  resolveWorkspaceMember,
  async (req: Request, res: Response) => {
    const repository = await loadRepository(paramOf(req, "workspaceId"), paramOf(req, "repoId"));
    const audits = await listRepoAudits({
      workspaceId: String(repository.workspaceId),
      repositoryId: String(repository._id),
    });
    return res.json({
      repository: { id: String(repository._id), fullName: repository.ownerLabels.fullName },
      audits,
    });
  },
);

findingsRouter.get(
  "/workspaces/:workspaceId/repositories/:repoId/audits/compare",
  requireAuth,
  resolveWorkspaceMember,
  async (req: Request, res: Response) => {
    const repository = await loadRepository(paramOf(req, "workspaceId"), paramOf(req, "repoId"));
    const base = String(req.query.base ?? "");
    const target = String(req.query.target ?? "");
    if (!base || !target) {
      throw AppError.badRequest("base and target query params are required");
    }
    return res.json(
      await compareAudits({
        workspaceId: String(repository.workspaceId),
        repositoryId: String(repository._id),
        baseAuditId: base,
        targetAuditId: target,
      }),
    );
  },
);
