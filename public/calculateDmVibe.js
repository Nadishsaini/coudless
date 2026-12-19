(function () {
  "use strict";

  function calculateDmVibe(messages) {
    const recent = [...(messages || [])]
      .sort((a, b) => Date.parse(a.timestamp) - Date.parse(b.timestamp))
      .slice(-20);
    if (!recent.length) return [];
    const badges = [];
    const lateNightCount = recent.filter((message) => {
      const hour = new Date(message.timestamp).getHours();
      return hour >= 0 && hour < 4;
    }).length;
    if (lateNightCount / recent.length > 0.40) badges.push("✳ LATE NIGHTERS");

    let gapSum = 0;
    let lengthSum = 0;
    for (let index = 1; index < recent.length; index += 1) {
      const previous = recent[index - 1];
      const current = recent[index];
      const gap = (Date.parse(current.timestamp) - Date.parse(previous.timestamp)) / 1000;
      if (gap >= 0) {
        gapSum += gap;
      }
      lengthSum += (current.body || "").length;
    }
    const averageGap = recent.length > 1 ? gapSum / (recent.length - 1) : 0;
    const averageLength = recent.length ? lengthSum / recent.length : 0;
    if (averageGap > 21600 && averageLength > 120) badges.push("🕰️ SLOW BURN");
    return badges;
  }

  window.calculateDmVibe = calculateDmVibe;
})();
