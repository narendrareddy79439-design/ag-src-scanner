// CE-TWP Node.js preload hook: fast-forwards setTimeout() inside Run B
if (process.env.AGSRC_TIME_WARP === "1") {
  const origSetTimeout = global.setTimeout;
  global.setTimeout = function (fn, ms, ...args) {
    const clamped = Math.min(5, Math.max(0, Number(ms) || 0));
    return origSetTimeout(fn, clamped, ...args);
  };
}
