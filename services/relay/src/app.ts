import type { FastifyInstance, FastifyRequest } from "fastify";
import Fastify from "fastify";
import cors from "@fastify/cors";
import { Redis } from "ioredis";
import { config as loadDotEnv } from "dotenv";
import type { Pool } from "pg";

import type { Env } from "./config/env.js";
import { loadEnv } from "./config/env.js";
import { ensureDatabaseSchema, createPgPool } from "./db/postgres.js";
import { registerMaintenanceRoutes } from "./http/maintenanceRoutes.js";
import { registerRoutes } from "./http/routes.js";
import { AuthService } from "./services/authService.js";
import { ConversationService } from "./services/conversationService.js";
import { DirectoryService } from "./services/directoryService.js";
import { MaintenanceService } from "./services/maintenanceService.js";
import { MemoryQueueService } from "./services/memoryQueueService.js";
import { PushService } from "./services/pushService.js";
import { QueueService, type QueueServiceLike } from "./services/queueService.js";
import { RateLimiter } from "./services/rateLimiter.js";
import { PostgresStampRelayRepository } from "./services/stampRepository.js";
import { StampService } from "./services/stampService.js";
import type { ServiceContainer } from "./types/services.js";
import { WsHub } from "./ws/hub.js";

export interface RelayRuntime {
  app: FastifyInstance;
  env: Env;
}

export interface BuildRelayAppOptions {
  env: Env;
  pgPool: Pool;
  /** End the pool when the app closes. Off when a caller shares its pool. */
  ownsPool?: boolean;
  /** Where log lines go. Defaults to stdout. */
  logStream?: NodeJS.WritableStream;
  /** Clock for rate-limit windows. */
  now?: () => number;
}

/**
 * Log lines name the method, the path without its query string (lookups put
 * usernames there) and the request id. Never the client address, port or
 * Host header.
 */
const logSerializers = {
  req(request: FastifyRequest) {
    return {
      id: request.id,
      method: request.method,
      path: request.url.split("?", 1)[0]
    };
  }
};

export async function buildRelayApp(
  options: BuildRelayAppOptions
): Promise<FastifyInstance> {
  const { env, pgPool } = options;

  const app = Fastify({
    logger: {
      level: "info",
      serializers: logSerializers,
      // pino adds the machine's hostname by default.
      base: { pid: process.pid },
      ...(options.logStream ? { stream: options.logStream } : {})
    },
    trustProxy: env.TRUST_PROXY
  });

  await app.register(cors, {
    origin: env.HELPER_WEB_ORIGIN
      ? env.HELPER_WEB_ORIGIN.split(",").map((origin) => origin.trim())
      : false,
    methods: ["GET", "POST", "OPTIONS"],
    allowedHeaders: ["content-type", "authorization"],
    // Lets the browser pages read how long to wait after a 429.
    exposedHeaders: ["retry-after"]
  });

  await ensureDatabaseSchema(pgPool);

  let redis: Redis | null = null;
  let queueService: QueueServiceLike = new MemoryQueueService(pgPool);

  if (env.REDIS_URL) {
    const candidate = new Redis(env.REDIS_URL, {
      maxRetriesPerRequest: 1,
      enableReadyCheck: true,
      lazyConnect: true
    });

    try {
      await candidate.connect();
      await candidate.ping();
      redis = candidate;
      queueService = new QueueService(redis, pgPool);
      app.log.info("queue.backend=redis");
    } catch (error) {
      app.log.warn({ err: error }, "queue.redis_unavailable_falling_back_to_memory");
      candidate.disconnect();
      queueService = new MemoryQueueService(pgPool);
    }
  } else {
    app.log.warn("queue.redis_url_missing_using_memory_queue");
  }

  const stampRepository = new PostgresStampRelayRepository(pgPool);
  const services: ServiceContainer = {
    authService: new AuthService(pgPool, env),
    directoryService: new DirectoryService(pgPool),
    conversationService: new ConversationService(pgPool),
    queueService,
    pushService: new PushService(pgPool),
    stampService: new StampService(stampRepository),
    rateLimiter: new RateLimiter(
      pgPool,
      env.JWT_SECRET,
      options.now ? { now: options.now } : {}
    ),
    maintenanceService: new MaintenanceService(pgPool)
  };

  const wsHub = new WsHub(app.server, services, app.log);
  await registerRoutes(app, services, wsHub);
  await registerMaintenanceRoutes(app, services, {
    cronSecret: env.CRON_SECRET
  });

  // The sweep runs after the response is sent, at most every 10 minutes
  // across all instances, and its errors never reach a request.
  app.addHook("onResponse", async (request) => {
    services.maintenanceService.kick(request.log);
  });

  app.addHook("onClose", async () => {
    await wsHub.close();
    if (redis) {
      await redis.quit();
    }
    if (options.ownsPool ?? true) {
      await pgPool.end();
    }
  });

  return app;
}

export async function createRelayRuntime(): Promise<RelayRuntime> {
  loadDotEnv();
  const env = loadEnv();
  const app = await buildRelayApp({
    env,
    pgPool: createPgPool(env.DATABASE_URL)
  });
  return {
    app,
    env
  };
}
