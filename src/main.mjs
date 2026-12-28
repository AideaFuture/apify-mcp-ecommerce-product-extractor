/**
 * Zero-dependency Apify Actor entrypoint for `apify-mcp-ecommerce-product-extractor`.
 *
 * Talks directly to Apify REST API v2 via native Node.js `fetch`:
 * - GET  /v2/key-value-stores/:id/records/INPUT
 * - POST /v2/datasets/:id/items
 * - POST /v2/actor-runs/:runId/charge (with mandatory `idempotency-key`)
 *
 * Honest Pay-Per-Event billing:
 * - Charges `product-extracted` ($0.01) ONCE per valid extracted product emitted.
 * - SSRF-blocked, HTTP/network/timeout errors, and non-product pages are NEVER charged.
 *
 * Also supports local CLI execution via `--local` (optionally `--input='<json>'`).
 */

import crypto from "node:crypto";
import { pathToFileURL } from "node:url";
import { runEcommercePipeline } from "./pipeline.mjs";

export const CHARGE_EVENT_NAME = "product-extracted";

export const DEFAULT_LOCAL_INPUT = Object.freeze({
  rawPages: [
    {
      url: "https://demo-store.example.com/products.json",
      format: "shopify-json",
      contentType: "application/json",
      body: JSON.stringify({
        products: [
          {
            id: 901234,
            title: "AeroBrew Espresso Kettle",
            handle: "aerobrew-espresso-kettle",
            vendor: "AeroBrew",
            product_type: "Kitchen",
            tags: ["coffee", "kettle", "electric"],
            body_html: "<p>Precision variable-temperature gooseneck kettle.</p>",
            images: [{ id: 1, src: "https://cdn.example.com/kettle-black.jpg" }],
            variants: [
              {
                id: 101,
                title: "Matte Black / 0.9L",
                sku: "AB-KTL-BLK-09",
                barcode: "0123456789012",
                price: "89.00",
                compare_at_price: "119.00",
                available: true,
                option1: "Matte Black",
                option2: "0.9L",
                image_id: 1,
              },
              {
                id: 102,
                title: "Brushed Steel / 0.9L",
                sku: "AB-KTL-STL-09",
                barcode: "0123456789029",
                price: "94.00",
                compare_at_price: null,
                available: false,
                option1: "Brushed Steel",
                option2: "0.9L",
              },
            ],
          },
        ],
      }),
    },
    {
      url: "https://shop.example.com/p/trail-running-shoe",
      format: "html",
      contentType: "text/html",
      body: `<!doctype html>
<html><head>
  <title>PeakRun Trail Pro Shoe</title>
  <link rel="canonical" href="https://shop.example.com/p/trail-running-shoe">
  <script type="application/ld+json">
  {
    "@context": "https://schema.org",
    "@graph": [
      {
        "@type": "Product",
        "name": "PeakRun Trail Pro Shoe",
        "sku": "PR-SHOE-42",
        "gtin13": "4006381333931",
        "brand": { "@type": "Brand", "name": "PeakRun" },
        "image": ["https://shop.example.com/images/trail-pro.jpg"],
        "offers": {
          "@type": "Offer",
          "price": "129.99",
          "priceCurrency": "USD",
          "availability": "https://schema.org/InStock",
          "priceSpecification": [
            { "@type": "UnitPriceSpecification", "price": "159.99", "priceType": "https://schema.org/StrikethroughPrice" }
          ]
        },
        "aggregateRating": { "@type": "AggregateRating", "ratingValue": "4.8", "reviewCount": 312 }
      },
      {
        "@type": "BreadcrumbList",
        "itemListElement": [
          { "@type": "ListItem", "position": 1, "name": "Footwear" },
          { "@type": "ListItem", "position": 2, "name": "Trail Running" }
        ]
      }
    ]
  }
  </script>
</head><body><h1>PeakRun Trail Pro Shoe</h1></body></html>`,
    },
  ],
  previousSnapshot: {
    "AB-KTL-BLK-09": { price: 119.0, availability: "in_stock" },
    "PR-SHOE-42": { price: 139.99, availability: "out_of_stock" },
  },
  dropAlertThresholdPercent: 5,
  maxProducts: 100,
  deduplicateProducts: true,
  includeMarkdownSummary: true,
});

export function createApifyRestClient(env = process.env, fetchImpl = globalThis.fetch) {
  const apiBase = (env.APIFY_API_BASE_URL || "https://api.apify.com").replace(/\/+$/, "");
  const token = env.APIFY_TOKEN || "";
  const kvsId = env.APIFY_DEFAULT_KEY_VALUE_STORE_ID || "";
  const datasetId = env.APIFY_DEFAULT_DATASET_ID || "";
  const runId = env.APIFY_ACTOR_RUN_ID || env.ACTOR_RUN_ID || "";
  const isCloud = Boolean(token && datasetId);

  const authHeaders = () => ({
    Authorization: `Bearer ${token}`,
    "Content-Type": "application/json",
  });

  return {
    isCloud,
    async getInput() {
      if (!isCloud || !kvsId) return null;
      const res = await fetchImpl(
        `${apiBase}/v2/key-value-stores/${encodeURIComponent(kvsId)}/records/INPUT`,
        { headers: { Authorization: `Bearer ${token}` } },
      );
      if (res.status === 404) return null;
      if (!res.ok) throw new Error(`Failed to fetch INPUT (HTTP ${res.status})`);
      return await res.json();
    },

    async pushData(item) {
      if (!isCloud) return;
      const items = Array.isArray(item) ? item : [item];
      if (items.length === 0) return;
      const res = await fetchImpl(
        `${apiBase}/v2/datasets/${encodeURIComponent(datasetId)}/items`,
        {
          method: "POST",
          headers: authHeaders(),
          body: JSON.stringify(items),
        },
      );
      if (!res.ok) throw new Error(`Failed to push dataset items (HTTP ${res.status})`);
    },

    async charge({ eventName = CHARGE_EVENT_NAME, count = 1 }) {
      if (!isCloud || !runId) return { eventChargeLimitReached: false, chargedEventCount: 0 };
      const idempotencyKey = `${new Date().toISOString()}-${crypto.randomUUID()}`;
      const res = await fetchImpl(
        `${apiBase}/v2/actor-runs/${encodeURIComponent(runId)}/charge`,
        {
          method: "POST",
          headers: {
            ...authHeaders(),
            "idempotency-key": idempotencyKey,
          },
          body: JSON.stringify({ eventName, count }),
        },
      );
      if (!res.ok) throw new Error(`PPE charge failed (HTTP ${res.status})`);
      const payload = await res.json().catch(() => ({}));
      return {
        eventChargeLimitReached: Boolean(payload?.data?.eventChargeLimitReached),
        chargedEventCount: payload?.data?.chargedCount ?? count,
      };
    },
  };
}

export async function runEcommerceExtractor(rawInput, deps = {}) {
  const input = rawInput || {};
  const hasSource =
    (Array.isArray(input.urls) && input.urls.length > 0) ||
    (Array.isArray(input.rawPages) && input.rawPages.length > 0);

  if (!hasSource) {
    throw new Error("Provide at least one target via 'urls' or 'rawPages'.");
  }

  const pushData = deps.pushData || (async () => {});
  const charge = deps.charge || (async () => ({ eventChargeLimitReached: false }));
  const log = deps.log || console;

  const pipeline = await runEcommercePipeline(input, {
    fetchImpl: deps.fetchImpl,
    dnsResolver: deps.dnsResolver,
    timeoutMs: deps.timeoutMs,
    maxResponseBytes: deps.maxResponseBytes,
  });

  for (const w of pipeline.warnings) {
    log.warn?.(`[ecommerce-extractor] ${w}`);
  }
  for (const e of pipeline.errors) {
    log.warn?.(`[ecommerce-extractor] Skipped ${e.url} (${e.errorCode}): ${e.errorMessage}`);
  }

  const products = [];
  let chargedCount = 0;
  let limitReached = false;

  // Persist & charge sequentially per valid product so eventChargeLimitReached halts cleanly.
  for (const product of pipeline.products) {
    await pushData(product);
    products.push(product);

    const chargeRes = await charge({ eventName: CHARGE_EVENT_NAME, count: 1 });
    chargedCount += 1;
    if (chargeRes?.eventChargeLimitReached) {
      limitReached = true;
      log.info?.(`[ecommerce-extractor] Charge limit reached after ${chargedCount} product(s); stopping.`);
      break;
    }
  }

  return {
    products,
    errors: pipeline.errors,
    warnings: pipeline.warnings,
    deduplicatedCount: pipeline.deduplicatedCount,
    chargedCount,
    limitReached,
  };
}

async function main() {
  const isLocal = process.argv.includes("--local");
  if (isLocal) {
    const rawArg = process.argv.find((a) => a.startsWith("--input="));
    const input = rawArg ? JSON.parse(rawArg.slice("--input=".length)) : DEFAULT_LOCAL_INPUT;
    const summary = await runEcommerceExtractor(input, {
      pushData: async (item) => console.log(JSON.stringify(item, null, 2)),
      charge: async ({ eventName, count }) => {
        console.error(`[local-ppe-sim] would charge ${eventName} x${count}`);
        return { eventChargeLimitReached: false };
      },
    });
    console.error(
      `[local] products=${summary.products.length} dedup=${summary.deduplicatedCount} errors=${summary.errors.length} charged=${summary.chargedCount}`,
    );
    if (summary.products.length === 0 && summary.errors.length > 0) process.exitCode = 1;
    return;
  }

  const client = createApifyRestClient(process.env);
  const input = (await client.getInput()) || DEFAULT_LOCAL_INPUT;
  const summary = await runEcommerceExtractor(input, {
    pushData: (item) => client.pushData(item),
    charge: (ev) => client.charge(ev),
    log: {
      info: (m) => console.log(m),
      warn: (m) => console.warn(m),
    },
  });
  console.log(
    `[done] products=${summary.products.length} dedup=${summary.deduplicatedCount} errors=${summary.errors.length} charged=${summary.chargedCount} limitReached=${summary.limitReached}`,
  );
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  main().catch((err) => {
    console.error(err);
    process.exit(1);
  });
}
