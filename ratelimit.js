'use strict';

// Counts failures per key. After `max` failures inside `windowMs`, the key is locked for `lockMs`.
class RateLimiter {
  constructor({ max, windowMs, lockMs, now = Date.now }) {
    this.max = max;
    this.windowMs = windowMs;
    this.lockMs = lockMs;
    this.now = now;
    this.map = new Map();
  }

  // Returns milliseconds remaining on a lock, or 0 if not locked.
  check(key) {
    const e = this.map.get(key);
    if (!e) return 0;
    const t = this.now();
    if (e.until > t) return e.until - t;
    if (e.until || t - e.first > this.windowMs) this.map.delete(key);
    return 0;
  }

  fail(key) {
    const t = this.now();
    let e = this.map.get(key);
    if (!e || e.until || t - e.first > this.windowMs) {
      e = { count: 0, first: t, until: 0 };
      this.map.set(key, e);
    }
    e.count += 1;
    if (e.count >= this.max) e.until = t + this.lockMs;
    return e;
  }

  reset(key) {
    this.map.delete(key);
  }

  sweep() {
    const t = this.now();
    for (const [k, e] of this.map) {
      if (e.until ? e.until <= t : t - e.first > this.windowMs) this.map.delete(k);
    }
  }
}

module.exports = { RateLimiter };
