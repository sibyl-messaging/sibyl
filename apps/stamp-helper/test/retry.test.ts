import { describe, expect, it } from "vitest";

import { retryDelay } from "../src/retry.js";

describe("retryDelay", () => {
  it("doubles from the normal interval and stops at the ceiling", () => {
    expect(retryDelay(1, 1_500, 15_000, undefined, () => 0)).toBe(1_500);
    expect(retryDelay(1, 1_500, 15_000, undefined, () => 1)).toBe(3_000);
    expect(retryDelay(3, 1_500, 15_000, undefined, () => 1)).toBe(12_000);
    expect(retryDelay(40, 1_500, 15_000, undefined, () => 1)).toBe(15_000);
  });

  it("honours a wait the relay asked for, up to four ceilings", () => {
    expect(retryDelay(1, 1_500, 15_000, 30_000, () => 0)).toBe(30_000);
    expect(retryDelay(1, 1_500, 15_000, 3_600_000, () => 0)).toBe(60_000);
  });
});
