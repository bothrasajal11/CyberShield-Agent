const API_URL = "http://127.0.0.1:8000/analyze-url";

const analyzedTabs = new Map();

function findRiskScore(data) {
  if (!data || typeof data !== "object") {
    return null;
  }

  for (const [key, value] of Object.entries(data)) {
    const normalizedKey = key.toLowerCase().replace(/[_-]/g, "");

    if (
      ["riskscore", "score"].includes(normalizedKey) &&
      typeof value === "number"
    ) {
      return value;
    }
  }

  for (const value of Object.values(data)) {
    if (value && typeof value === "object") {
      const score = findRiskScore(value);

      if (score !== null) {
        return score;
      }
    }
  }

  return null;
}

function findVerdict(data) {
  if (!data || typeof data !== "object") {
    return null;
  }

  const verdictKeys = [
    "severity",
    "decision",
    "verdict",
    "status",
    "classification"
  ];

  for (const [key, value] of Object.entries(data)) {
    if (
      verdictKeys.includes(key.toLowerCase()) &&
      typeof value === "string"
    ) {
      return value;
    }
  }

  for (const value of Object.values(data)) {
    if (value && typeof value === "object") {
      const verdict = findVerdict(value);

      if (verdict !== null) {
        return verdict;
      }
    }
  }

  return null;
}

async function analyzeWebsite(tabId, pageUrl) {
  try {
    console.log("CyberShield detected website:", pageUrl);

    const response = await fetch(API_URL, {
      method: "POST",
      headers: {
        "Content-Type": "application/json"
      },
      body: JSON.stringify({
        url: pageUrl
      })
    });

    if (!response.ok) {
      throw new Error(`API returned HTTP ${response.status}`);
    }

    const result = await response.json();

    console.log("CyberShield Security Analysis:", result);

    const riskScore = findRiskScore(result);
    const verdict = findVerdict(result) || "Analysis completed";

    console.log("CyberShield Risk Score:", riskScore);
    console.log("CyberShield Verdict:", verdict);

    if (riskScore !== null && riskScore >= 40) {
      const message =
        `Risk Score: ${riskScore}/100\n` +
        `Verdict: ${verdict}\n` +
        "Avoid entering personal information.";

      chrome.notifications.create(
        `cybershield-${tabId}-${Date.now()}`,
        {
          type: "basic",
          iconUrl: chrome.runtime.getURL("icons/icon128.png"),
          title: "CyberShield Security Warning",
          message: message,
          priority: 2
        }
      );
    }
  } catch (error) {
    console.error("CyberShield API Error:", error.message);
  }
}

chrome.tabs.onUpdated.addListener((tabId, changeInfo, tab) => {
  if (changeInfo.status !== "complete") {
    return;
  }

  const pageUrl = tab.url;

  if (!pageUrl || !pageUrl.startsWith("http")) {
    return;
  }

  if (
    pageUrl.includes("localhost") ||
    pageUrl.includes("127.0.0.1")
  ) {
    return;
  }

  if (analyzedTabs.get(tabId) === pageUrl) {
    return;
  }

  analyzedTabs.set(tabId, pageUrl);

  analyzeWebsite(tabId, pageUrl);
});

chrome.tabs.onRemoved.addListener((tabId) => {
  analyzedTabs.delete(tabId);
});

console.log("CyberShield browser monitoring started.");
