/**
 * Competitor price-drop, price-increase, and stock-change diff engine.
 */

function round2(n) {
  return Math.round(n * 100) / 100;
}

function lookupPrevious(product, snapshot) {
  if (!snapshot || typeof snapshot !== "object" || Array.isArray(snapshot)) return null;
  const candidates = [product.sku, product.canonicalUrl, product.url, product.gtin].filter(Boolean);
  const lowerMap = new Map();
  for (const [k, v] of Object.entries(snapshot)) {
    if (v && typeof v === "object") lowerMap.set(String(k).trim().toLowerCase(), v);
  }
  for (const key of candidates) {
    const match = lowerMap.get(String(key).trim().toLowerCase());
    if (match) return { matchedKey: key, baseline: match };
  }
  return null;
}

/**
 * Compute price & stock delta between a normalized product record and `previousSnapshot`.
 */
export function applySnapshotDiff(product, previousSnapshot, { dropAlertThresholdPercent = 5 } = {}) {
  const threshold = Math.max(0, Math.min(100, Number(dropAlertThresholdPercent) || 0));
  const hit = lookupPrevious(product, previousSnapshot);
  if (!hit) {
    return {
      matchedKey: null,
      previousPrice: null,
      priceChangeAmount: null,
      priceChangePercent: null,
      direction: "new",
      previousAvailability: null,
      stockChanged: false,
      backInStock: false,
      outOfStockAlert: false,
      alertTriggered: false,
    };
  }

  const prevPrice =
    typeof hit.baseline.price === "number" && Number.isFinite(hit.baseline.price)
      ? round2(hit.baseline.price)
      : null;
  const prevAvail =
    typeof hit.baseline.availability === "string" && hit.baseline.availability.trim()
      ? hit.baseline.availability.trim().toLowerCase()
      : null;

  let priceChangeAmount = null;
  let priceChangePercent = null;
  let direction = "unchanged";

  if (prevPrice !== null && typeof product.price === "number" && Number.isFinite(product.price)) {
    priceChangeAmount = round2(product.price - prevPrice);
    if (prevPrice > 0) {
      priceChangePercent = round2((priceChangeAmount / prevPrice) * 100);
    }
    if (priceChangeAmount < 0) direction = "price_drop";
    else if (priceChangeAmount > 0) direction = "price_increase";
    else direction = "unchanged";
  }

  const stockChanged = Boolean(prevAvail && product.availability && prevAvail !== product.availability);
  const backInStock = stockChanged && prevAvail === "out_of_stock" && product.availability === "in_stock";
  const outOfStockAlert = stockChanged && prevAvail === "in_stock" && product.availability === "out_of_stock";

  const significantDrop =
    direction === "price_drop" &&
    priceChangePercent !== null &&
    Math.abs(priceChangePercent) >= threshold;

  return {
    matchedKey: hit.matchedKey,
    previousPrice: prevPrice,
    priceChangeAmount,
    priceChangePercent,
    direction,
    previousAvailability: prevAvail,
    stockChanged,
    backInStock,
    outOfStockAlert,
    alertTriggered: Boolean(significantDrop || stockChanged),
  };
}
