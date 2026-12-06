import type { FastifyRequest, preHandlerAsyncHookHandler } from "fastify";

import {
  RATE_LIMITS,
  type RateLimitCheck,
  type RateLimitRule
} from "../services/rateLimiter.js";
import type { ServiceContainer } from "../types/services.js";
import { HttpError } from "../utils/httpError.js";

export class RateLimitError extends HttpError {
  constructor(readonly retryAfterSeconds: number) {
    super(429, "Too many requests. Try again soon.");
  }
}

/**
 * Counts the request against every check and throws 429 if any is over its
 * limit. If the counters cannot be reached the request goes ahead: a broken
 * limiter must not take the relay down with it.
 */
export async function enforceRateLimit(
  request: FastifyRequest,
  services: ServiceContainer,
  checks: readonly RateLimitCheck[]
): Promise<void> {
  let result;
  try {
    result = await services.rateLimiter.hit(checks);
  } catch (error) {
    request.log.warn({ err: error }, "rate_limit.unavailable");
    return;
  }
  if (!result.allowed) {
    throw new RateLimitError(result.retryAfterSeconds);
  }
}

/** A preHandler that limits a route per client address. */
export function limitByAddress(
  services: ServiceContainer,
  rule: RateLimitRule
): preHandlerAsyncHookHandler {
  return async (request) => {
    await enforceRateLimit(request, services, [
      { rule, subject: request.ip }
    ]);
  };
}

/**
 * For borrowed-phone calls: per registration token, plus a looser cap per
 * client address. A body without a usable token still counts against the
 * address; the route then rejects it.
 */
export function limitHelperCall(
  services: ServiceContainer
): preHandlerAsyncHookHandler {
  return async (request) => {
    const checks: RateLimitCheck[] = [
      { rule: RATE_LIMITS.helperAddress, subject: request.ip }
    ];
    const token = (request.body as { registrationToken?: unknown } | null)
      ?.registrationToken;
    if (typeof token === "string" && token.length > 0 && token.length <= 512) {
      checks.push({ rule: RATE_LIMITS.helperToken, subject: token });
    }
    await enforceRateLimit(request, services, checks);
  };
}
