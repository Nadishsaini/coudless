(function () {
  "use strict";

  const MAX_MESSAGES = 5;

  function getGcLife(messages, ownId, now = Date.now()) {
    const cutoff = now - 60 * 60 * 1000;
    const timestamps = messages
      .filter((message) => message && message.senderId === ownId && message.kind === "group_message")
      .map((message) => Date.parse(message.timestamp))
      .filter((timestamp) => Number.isFinite(timestamp) && timestamp >= cutoff)
      .sort((a, b) => a - b);
    const remainingLife = Math.max(0, MAX_MESSAGES - timestamps.length);
    const oldest = timestamps[0];
    const rechargeMs = remainingLife < MAX_MESSAGES && oldest
      ? Math.max(0, oldest + 60 * 60 * 1000 - now)
      : 0;
    return { remainingLife, rechargeMs, timestamps };
  }

  function formatCountdown(milliseconds) {
    const seconds = Math.max(0, Math.ceil(milliseconds / 1000));
    return `${String(Math.floor(seconds / 60)).padStart(2, "0")}:${String(seconds % 60).padStart(2, "0")}`;
  }

  window.useGcLife = { MAX_MESSAGES, getGcLife, formatCountdown };
})();
