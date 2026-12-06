import { describe, expect, it } from "vitest";

import { PollStoppedError, repeat, retryDelay, type RepeatOptions } from "../src/repeat.js";

class Busy extends Error {}

function options(overrides: Partial<RepeatOptions> = {}) {
  const waits: number[] = [];
  const events: string[] = [];
  const base: RepeatOptions = {
    intervalMs: 1_000,
    maxDelayMs: 30_000,
    isStopped: () => false,
    isRetryable: (error) => error instanceof Busy,
    onTrouble: (_error, failures) => events.push(`trouble:${failures}`),
    onRecovered: () => events.push("recovered"),
    sleep: async (ms) => {
      waits.push(ms);
    },
    random: () => 0.5,
    ...overrides
  };
  return { base, waits, events };
}

describe("repeat", () => {
  it("waits between checks until a step returns a value", async () => {
    const { base, waits } = options();
    let calls = 0;
    const value = await repeat(async () => (++calls === 3 ? "done" : undefined), base);
    expect(value).toBe("done");
    expect(waits).toEqual([1_000, 1_000]);
  });

  it("keeps going through a dropped connection and says when it is back", async () => {
    const { base, waits, events } = options();
    const script = ["busy", "busy", "busy", "wait", "ok"];
    const value = await repeat(async () => {
      const next = script.shift();
      if (next === "busy") throw new Busy();
      return next === "ok" ? 42 : undefined;
    }, base);
    expect(value).toBe(42);
    expect(events).toEqual(["trouble:1", "trouble:2", "trouble:3", "recovered"]);
    // Exponential with jitter: 2 s, 4 s and 8 s ceilings at random 0.5.
    expect(waits).toEqual([1_500, 3_000, 6_000, 1_000]);
  });

  it("never waits longer than the limit, unless the relay asks", () => {
    const { base } = options();
    expect(retryDelay(50, new Busy(), base, () => 1)).toBe(30_000);
    expect(retryDelay(1, new Busy(), base, () => 0)).toBe(1_000);
    expect(
      retryDelay(1, new Busy(), { ...base, retryAfterMs: () => 45_000 }, () => 0)
    ).toBe(45_000);
    // A huge Retry-After is capped so the page does not go silent for hours.
    expect(
      retryDelay(1, new Busy(), { ...base, retryAfterMs: () => 10_000_000 }, () => 0)
    ).toBe(120_000);
  });

  it("hands any other error straight back", async () => {
    const { base, waits } = options();
    await expect(
      repeat(async () => {
        throw new Error("bad request");
      }, base)
    ).rejects.toThrow("bad request");
    expect(waits).toEqual([]);
  });

  it("stops when the page moves on, even mid-check", async () => {
    let stopped = false;
    const { base } = options({ isStopped: () => stopped });
    await expect(
      repeat(async () => {
        stopped = true;
        return "too late";
      }, base)
    ).rejects.toBeInstanceOf(PollStoppedError);

    stopped = false;
    let calls = 0;
    await expect(
      repeat(async () => {
        calls += 1;
        if (calls === 2) stopped = true;
        throw new Busy();
      }, base)
    ).rejects.toBeInstanceOf(PollStoppedError);
    expect(calls).toBe(2);
  });
});
