/**
 * Simple bounded-memory sliding-window rate limiter.
 */
export class RateLimiter {
  /**
   * @param {{ windowMs: number, maxRequests: number, maxKeys?: number }} options
   */
  constructor({ windowMs, maxRequests, maxKeys = 5000 }) {
    this.windowMs = windowMs;
    this.maxRequests = maxRequests;
    this.maxKeys = maxKeys;
    /** @type {Map<string, number[]>} */
    this.hits = new Map();
  }

  /**
   * @param {string} key
   * @param {number} [nowMs=Date.now()]
   * @returns {{ allowed: boolean, remaining: number, retryAfterSeconds: number }}
   */
  check(key, nowMs = Date.now()) {
    const cutoff = nowMs - this.windowMs;
    let timestamps = this.hits.get(key);
    if (timestamps) {
      timestamps = timestamps.filter((t) => t > cutoff);
    } else {
      timestamps = [];
    }

    if (timestamps.length >= this.maxRequests) {
      this.hits.set(key, timestamps);
      const retryAfterMs = Math.max(1000, timestamps[0] + this.windowMs - nowMs);
      return {
        allowed: false,
        remaining: 0,
        retryAfterSeconds: Math.ceil(retryAfterMs / 1000),
      };
    }

    timestamps.push(nowMs);
    this.hits.set(key, timestamps);

    // Opportunistic cleanup to keep map bounded
    if (this.hits.size > this.maxKeys) {
      for (const [k, list] of this.hits.entries()) {
        const fresh = list.filter((t) => t > cutoff);
        if (fresh.length === 0) {
          this.hits.delete(k);
        } else {
          this.hits.set(k, fresh);
        }
      }
      // If still over cap after pruning expired entries, drop oldest key
      if (this.hits.size > this.maxKeys) {
        const firstKey = this.hits.keys().next().value;
        if (firstKey !== undefined) this.hits.delete(firstKey);
      }
    }

    return {
      allowed: true,
      remaining: Math.max(0, this.maxRequests - timestamps.length),
      retryAfterSeconds: 0,
    };
  }
}
