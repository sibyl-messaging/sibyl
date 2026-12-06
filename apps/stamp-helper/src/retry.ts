// How long to wait before asking the relay again after a failure: doubling
// from the normal interval up to a ceiling, half fixed and half random so
// many phones that lost the relay together do not all return at once. A wait
// the relay asked for (Retry-After) wins, within reason.
export function retryDelay(
  failures: number,
  intervalMs: number,
  maxDelayMs: number,
  askedMs: number | undefined,
  random: () => number = Math.random
): number {
  const ceiling = Math.min(maxDelayMs, intervalMs * 2 ** Math.min(failures, 16));
  const backoff = ceiling / 2 + (random() * ceiling) / 2;
  return Math.max(backoff, Math.min(askedMs ?? 0, maxDelayMs * 4));
}
