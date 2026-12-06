import { createHash, timingSafeEqual } from "node:crypto";

import type { FastifyInstance } from "fastify";

import type { ServiceContainer } from "../types/services.js";

export interface MaintenanceRouteOptions {
  /** Unset turns the route off. */
  cronSecret?: string | undefined;
}

/**
 * GET /internal/maintenance runs the sweep now and returns what it removed.
 * Vercel cron calls it daily and sends `Authorization: Bearer $CRON_SECRET`.
 */
export async function registerMaintenanceRoutes(
  app: FastifyInstance,
  services: ServiceContainer,
  options: MaintenanceRouteOptions
): Promise<void> {
  const { cronSecret } = options;

  app.get("/internal/maintenance", async (request, reply) => {
    if (!cronSecret) {
      return reply.status(404).send({ error: "Not found" });
    }
    if (!bearerMatches(request.headers.authorization, cronSecret)) {
      return reply.status(401).send({ error: "Not allowed" });
    }
    const purged = await services.maintenanceService.runNow();
    request.log.info({ purged }, "maintenance.cron");
    return { ok: true, purged };
  });
}

// Compares digests so the time taken says nothing about the secret.
function bearerMatches(header: string | undefined, secret: string): boolean {
  if (!header?.startsWith("Bearer ")) {
    return false;
  }
  const digest = (value: string) => createHash("sha256").update(value, "utf8").digest();
  return timingSafeEqual(digest(header.slice("Bearer ".length)), digest(secret));
}
