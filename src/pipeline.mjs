/**
 * End-to-end e-commerce extraction pipeline combining bounded SSRF-safe fetching,
 * Shopify JSON / HTML dual-engine parsing, deduplication, and snapshot diff alerts.
 */

import { mapWithConcurrency, safeFetchText } from "./ssrf-guard.mjs";
import { isShopifyJsonUrl, parseProductHtml, parseShopifyJson } from "./parser.mjs";
import { applySnapshotDiff } from "./diff.mjs";

function buildMarkdownSummary(product) {
  const priceStr =
    product.price !== null
      ? `${product.currency ? `${product.currency} ` : ""}${product.price.toFixed(2)}`
      : "N/A";
  const discStr = product.discountPercent !== null ? ` (-${product.discountPercent}%)` : "";
  const alertStr = product.diff?.alertTriggered
    ? ` | ALERT: ${product.diff.direction}${product.diff.stockChanged ? "+stock" : ""}`
    : "";
  return (
    `**${product.title}** | ${priceStr}${discStr} | Stock: \`${product.availability}\` | ` +
    `SKU: \`${product.sku || "n/a"}\` | Sources: ${product.extractionSources.join(",")}${alertStr}`
  );
}

function parsePagePayload({ url, format, contentType, body }) {
  const lowerCt = String(contentType || "").toLowerCase();
  const explicitShopify = format === "shopify-json" || format === "json";
  const looksJson =
    explicitShopify ||
    lowerCt.includes("application/json") ||
    lowerCt.includes("text/json") ||
    isShopifyJsonUrl(url) ||
    /^\s*\{[\s\S]*"(?:products|product)"\s*:/.test(String(body || ""));

  if (looksJson) {
    try {
      const shopifyItems = parseShopifyJson(body, url);
      if (shopifyItems.length > 0) return shopifyItems;
    } catch {
      if (explicitShopify) return [];
    }
  }
  return parseProductHtml(body, url);
}

/**
 * Execute extraction over `urls` and/or inline `rawPages`.
 */
export async function runEcommercePipeline(input = {}, deps = {}) {
  const urls = Array.isArray(input.urls)
    ? Array.from(new Set(input.urls.map((u) => String(u).trim()).filter(Boolean)))
    : [];
  const rawPages = Array.isArray(input.rawPages) ? input.rawPages : [];
  const maxProducts = Math.max(1, Math.min(500, Number(input.maxProducts) || 100));
  const deduplicateProducts = input.deduplicateProducts !== false;
  const includeMarkdownSummary = input.includeMarkdownSummary !== false;
  const concurrency = Math.max(1, Math.min(12, Number(input.concurrency) || 4));
  const hasSnapshot =
    input.previousSnapshot && typeof input.previousSnapshot === "object" && !Array.isArray(input.previousSnapshot);
  const dropAlertThresholdPercent = Number(input.dropAlertThresholdPercent ?? 5);

  const products = [];
  const errors = [];
  const warnings = [];
  const seenHashes = new Set();
  let deduplicatedCount = 0;

  function acceptExtracted(items) {
    for (const item of items) {
      if (products.length >= maxProducts) {
        warnings.push(`Reached maxProducts=${maxProducts}; remaining products omitted.`);
        return;
      }
      if (deduplicateProducts && seenHashes.has(item.contentHash)) {
        deduplicatedCount += 1;
        continue;
      }
      seenHashes.add(item.contentHash);
      if (hasSnapshot) {
        item.diff = applySnapshotDiff(item, input.previousSnapshot, { dropAlertThresholdPercent });
      }
      if (includeMarkdownSummary) {
        item.tokenOptimizedMarkdown = buildMarkdownSummary(item);
      }
      products.push(item);
    }
  }

  // 1. Inline rawPages (offline / CI / MCP inline mode).
  for (const page of rawPages) {
    if (!page || typeof page !== "object" || typeof page.body !== "string") {
      warnings.push("Skipped invalid rawPages entry (missing string 'body').");
      continue;
    }
    const items = parsePagePayload({
      url: String(page.url || ""),
      format: String(page.format || "").toLowerCase(),
      contentType: String(page.contentType || ""),
      body: page.body,
    });
    if (items.length === 0) {
      warnings.push(`No valid product detected in rawPage '${page.url || "(inline)"}' (uncharged).`);
    } else {
      acceptExtracted(items);
    }
  }

  // 2. Live URL fetches with SSRF guard + bounded concurrency.
  if (urls.length > 0 && products.length < maxProducts) {
    const fetchOutcomes = await mapWithConcurrency(urls, concurrency, async (targetUrl) => {
      try {
        const res = await safeFetchText(targetUrl, {
          fetchImpl: deps.fetchImpl,
          dnsResolver: deps.dnsResolver,
          timeoutMs: input.timeoutMs || deps.timeoutMs || 10_000,
          maxResponseBytes: input.maxResponseBytes || deps.maxResponseBytes || 3_000_000,
          userAgent: input.userAgent,
        });
        const items = parsePagePayload(res);
        return { ok: true, url: res.url, items };
      } catch (err) {
        return {
          ok: false,
          url: targetUrl,
          errorCode: err?.code || "FETCH_ERROR",
          errorMessage: err?.message || String(err),
        };
      }
    });

    for (const out of fetchOutcomes) {
      if (!out.ok) {
        errors.push({ url: out.url, errorCode: out.errorCode, errorMessage: out.errorMessage });
        continue;
      }
      if (out.items.length === 0) {
        warnings.push(`No valid product detected at '${out.url}' (uncharged).`);
        continue;
      }
      acceptExtracted(out.items);
    }
  }

  return {
    products,
    errors,
    warnings,
    deduplicatedCount,
  };
}
