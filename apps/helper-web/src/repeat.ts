// One way to wait for something on the relay. A dropped connection or a busy
// relay slows the checks down instead of ending them, and the page says it is
// reconnecting until a check gets through again.

export class PollStoppedError extends Error {
  constructor() {
    super("Stopped waiting");
    this.name = "PollStoppedError";
  }
}

export interface RepeatOptions {
  /** Wait between checks while all is well. */
  intervalMs: number;
  /** Longest wait between checks after repeated failures. */
  maxDelayMs: number;
  /** Checked before and after every attempt. */
  isStopped: () => boolean;
  /** Failures worth retrying, such as a dropped connection or a busy relay. */
  isRetryable: (error: unknown) => boolean;
  /** A wait the relay asked for, such as Retry-After. */
  retryAfterMs?: (error: unknown) => number | undefined;
  onTrouble?: (error: unknown, failures: number) => void;
  onRecovered?: () => void;
  sleep?: (ms: number) => Promise<void>;
  random?: () => number;
}

/**
 * Runs `step` until it returns a value other than `undefined`. Retryable
 * failures back off exponentially (with jitter) up to `maxDelayMs`; any other
 * failure is thrown to the caller.
 */
export async function repeat<T>(
  step: () => Promise<T | undefined>,
  options: RepeatOptions
): Promise<T> {
  const sleep = options.sleep ?? defaultSleep;
  const random = options.random ?? Math.random;
  let failures = 0;
  for (;;) {
    if (options.isStopped()) throw new PollStoppedError();
    let result: T | undefined;
    try {
      result = await step();
    } catch (error) {
      if (error instanceof PollStoppedError) throw error;
      if (options.isStopped()) throw new PollStoppedError();
      if (!options.isRetryable(error)) throw error;
      failures += 1;
      options.onTrouble?.(error, failures);
      await sleep(retryDelay(failures, error, options, random));
      continue;
    }
    if (options.isStopped()) throw new PollStoppedError();
    if (failures > 0) {
      failures = 0;
      options.onRecovered?.();
    }
    if (result !== undefined) return result;
    await sleep(options.intervalMs);
  }
}

export function retryDelay(
  failures: number,
  error: unknown,
  options: Pick<RepeatOptions, "intervalMs" | "maxDelayMs" | "retryAfterMs">,
  random: () => number = Math.random
): number {
  const ceiling = Math.min(
    options.maxDelayMs,
    options.intervalMs * 2 ** Math.min(failures, 16)
  );
  // Half fixed, half random, so many phones that lost the relay together do
  // not all come back in the same instant.
  const backoff = ceiling / 2 + (random() * ceiling) / 2;
  const asked = options.retryAfterMs?.(error) ?? 0;
  return Math.max(backoff, Math.min(asked, options.maxDelayMs * 4));
}

function defaultSleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}
