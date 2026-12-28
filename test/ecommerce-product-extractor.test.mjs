import test from "node:test";
import assert from "node:assert/strict";
import {
  assertSafeUrlWithDns,
  isBlockedIp,
  mapWithConcurrency,
  normalizeAndValidateUrl,
  safeFetchText,
} from "../src/ssrf-guard.mjs";
import {
  computeContentHash,
  computeDiscountPercent,
  detectCurrency,
  isShopifyJsonUrl,
  normalizeAvailability,
  parsePriceValue,
  parseProductHtml,
  parseShopifyJson,
} from "../src/parser.mjs";
import { applySnapshotDiff } from "../src/diff.mjs";
import { runEcommercePipeline } from "../src/pipeline.mjs";
import {
  CHARGE_EVENT_NAME,
  DEFAULT_LOCAL_INPUT,
  createApifyRestClient,
  runEcommerceExtractor,
} from "../src/main.mjs";

// 1. Price, currency, discount, availability normalization
test("parsePriceValue handles US, EU, spaced, and numeric prices accurately", () => {
  assert.equal(parsePriceValue("$1,299.99"), 1299.99);
  assert.equal(parsePriceValue("€1.299,99"), 1299.99);
  assert.equal(parsePriceValue("49,50 EUR"), 49.5);
  assert.equal(parsePriceValue("¥12800"), 12800);
  assert.equal(parsePriceValue("1 299.00 USD"), 1299);
  assert.equal(parsePriceValue(79.956), 79.96);
  assert.equal(parsePriceValue("no price"), null);
});

test("detectCurrency distinguishes USD, CAD, AUD, EUR, GBP, JPY, CNY, and ISO hints", () => {
  assert.equal(detectCurrency("$49.99"), "USD");
  assert.equal(detectCurrency("CA$49.99"), "CAD");
  assert.equal(detectCurrency("A$49.99"), "AUD");
  assert.equal(detectCurrency("€19,99"), "EUR");
  assert.equal(detectCurrency("£25.00"), "GBP");
  assert.equal(detectCurrency("¥3500"), "JPY");
  assert.equal(detectCurrency("CN¥199"), "CNY");
  assert.equal(detectCurrency("100", "gbp"), "GBP");
});

test("normalizeAvailability maps schema.org URLs, booleans, and free-text states", () => {
  assert.equal(normalizeAvailability("https://schema.org/InStock"), "in_stock");
  assert.equal(normalizeAvailability("https://schema.org/OutOfStock"), "out_of_stock");
  assert.equal(normalizeAvailability("https://schema.org/PreOrder"), "preorder");
  assert.equal(normalizeAvailability("Sold Out"), "out_of_stock");
  assert.equal(normalizeAvailability("LimitedAvailability"), "in_stock");
  assert.equal(normalizeAvailability(true), "in_stock");
  assert.equal(normalizeAvailability(false), "out_of_stock");
  assert.equal(normalizeAvailability(""), "unknown");
});

test("computeDiscountPercent calculates exact discount and rejects non-discounted prices", () => {
  assert.equal(computeDiscountPercent(75, 100), 25);
  assert.equal(computeDiscountPercent(89, 119), 25.21);
  assert.equal(computeDiscountPercent(100, 100), null);
  assert.equal(computeDiscountPercent(120, 100), null);
  assert.equal(computeDiscountPercent(null, 100), null);
});

// 2. SSRF guard & safe fetch
test("normalizeAndValidateUrl blocks SSRF hosts, private IPs, credentials, and bad schemes", () => {
  assert.throws(() => normalizeAndValidateUrl("http://localhost:3000/products.json"), /Blocked/);
  assert.throws(() => normalizeAndValidateUrl("http://169.254.169.254/latest/meta-data"), /Blocked/);
  assert.throws(() => normalizeAndValidateUrl("http://10.0.0.5/item"), /Blocked/);
  assert.throws(() => normalizeAndValidateUrl("http://[::1]/products.json"), /Blocked/);
  assert.throws(() => normalizeAndValidateUrl("http://2130706433/"), /Blocked/);
  assert.throws(() => normalizeAndValidateUrl("file:///etc/passwd"), /Blocked/);
  assert.throws(() => normalizeAndValidateUrl("https://user:pass@shop.example.com/item"), /credentials/);
  const clean = normalizeAndValidateUrl("https://shop.example.com/item?utm_source=ads&variant=2#details");
  assert.equal(clean, "https://shop.example.com/item?variant=2");
});

test("isBlockedIp catches RFC1918, CGNAT, IPv6 ULA, and IPv4-mapped IPv6", () => {
  for (const ip of ["10.1.2.3", "172.20.0.1", "192.168.10.1", "100.64.0.9", "127.0.0.1", "169.254.169.254", "::1", "fd00::1", "::ffff:127.0.0.1"]) {
    assert.equal(isBlockedIp(ip), true, ip);
  }
  assert.equal(isBlockedIp("93.184.216.34"), false);
});

test("assertSafeUrlWithDns rejects hostnames resolving to private IPs", async () => {
  await assert.rejects(
    () =>
      assertSafeUrlWithDns("https://rebind.example.com/p/1", {
        dnsResolver: async () => [{ address: "10.0.0.42", family: 4 }],
      }),
    /resolved to blocked IP/,
  );
});

test("safeFetchText blocks redirect to metadata IP and enforces response byte limit", async () => {
  await assert.rejects(
    () =>
      safeFetchText("https://shop.example.com/p/1", {
        fetchImpl: async () =>
          new Response(null, {
            status: 302,
            headers: { location: "http://169.254.169.254/latest/meta-data" },
          }),
      }),
    /Blocked/,
  );

  await assert.rejects(
    () =>
      safeFetchText("https://shop.example.com/huge", {
        maxResponseBytes: 1024,
        fetchImpl: async () =>
          new Response("x".repeat(2500), {
            status: 200,
            headers: { "content-type": "text/html" },
          }),
      }),
    /maxResponseBytes/,
  );
});

// 3. Engine 1: Shopify Storefront JSON
test("isShopifyJsonUrl detects catalog and single-product JSON endpoints", () => {
  assert.equal(isShopifyJsonUrl("https://brand.myshopify.com/products.json?limit=50"), true);
  assert.equal(isShopifyJsonUrl("https://brand.com/products/canvas-tote.json"), true);
  assert.equal(isShopifyJsonUrl("https://brand.com/products/canvas-tote"), false);
});

test("parseShopifyJson parses multi-variant catalog with lowest available price and discount", () => {
  const payload = {
    products: [
      {
        id: 1,
        title: "Canvas Tote &amp; Pack",
        handle: "canvas-tote",
        vendor: "NordicBag",
        product_type: "Bags",
        tags: "travel, canvas",
        body_html: "<p>Heavyweight waxed canvas.</p>",
        images: [{ id: 11, src: "https://cdn.shop.com/tote-1.jpg" }],
        variants: [
          { id: 101, title: "SoldOut Cheap", sku: "BAG-SO", price: "29.00", compare_at_price: null, available: false, option1: "Red" },
          { id: 102, title: "Olive", sku: "BAG-OLV", barcode: "1234567890123", price: "45.00", compare_at_price: "60.00", available: true, option1: "Olive", image_id: 11 },
          { id: 103, title: "Black", sku: "BAG-BLK", price: "50.00", compare_at_price: "60.00", available: true, option1: "Black" },
        ],
      },
    ],
  };
  const items = parseShopifyJson(payload, "https://brand.com/products.json");
  assert.equal(items.length, 1);
  const p = items[0];
  assert.equal(p.title, "Canvas Tote & Pack");
  assert.equal(p.brand, "NordicBag");
  assert.equal(p.price, 45);
  assert.equal(p.compareAtPrice, 60);
  assert.equal(p.discountPercent, 25);
  assert.equal(p.sku, "BAG-OLV");
  assert.equal(p.gtin, "1234567890123");
  assert.equal(p.availability, "in_stock");
  assert.equal(p.variants.length, 3);
  assert.equal(p.canonicalUrl, "https://brand.com/products/canvas-tote");
  assert.deepEqual(p.categories, ["Bags", "travel", "canvas"]);
  assert.deepEqual(p.extractionSources, ["shopify-json"]);
});

test("parseShopifyJson handles single-product payload where all variants are out of stock", () => {
  const payload = {
    product: {
      title: "Limited Cap",
      handle: "limited-cap",
      vendor: "HatCo",
      variants: [
        { id: 201, title: "One Size", sku: "CAP-01", price: "32.00", available: false },
      ],
    },
  };
  const items = parseShopifyJson(payload, "https://hatco.com/products/limited-cap.json");
  assert.equal(items.length, 1);
  assert.equal(items[0].availability, "out_of_stock");
  assert.equal(items[0].price, 32);
});

// 4. Engine 2: Universal HTML (JSON-LD @graph, ProductGroup, AggregateOffer, OG, Microdata, Fallback)
test("parseProductHtml extracts JSON-LD @graph Product with BreadcrumbList, Rating, and StrikethroughPrice", () => {
  const html = `<!doctype html><html><head>
    <link rel="canonical" href="https://shop.example/p/mixer">
    <script type="application/ld+json">{
      "@context": "https://schema.org",
      "@graph": [
        {
          "@type": "Product",
          "name": "ProStand Mixer",
          "sku": "MIX-900",
          "gtin13": "4006381333931",
          "brand": { "@type": "Brand", "name": "ChefPro" },
          "image": ["https://shop.example/img/mixer.jpg"],
          "offers": {
            "@type": "Offer",
            "price": "249.00",
            "priceCurrency": "EUR",
            "availability": "https://schema.org/InStock",
            "priceSpecification": [
              { "@type": "UnitPriceSpecification", "price": "299.00", "priceType": "https://schema.org/StrikethroughPrice" }
            ]
          },
          "aggregateRating": { "@type": "AggregateRating", "ratingValue": "4.7", "reviewCount": 88 }
        },
        {
          "@type": "BreadcrumbList",
          "itemListElement": [
            { "@type": "ListItem", "position": 1, "name": "Kitchen" },
            { "@type": "ListItem", "position": 2, "name": "Mixers" }
          ]
        }
      ]
    }</script>
  </head><body></body></html>`;
  const [p] = parseProductHtml(html, "https://shop.example/p/mixer");
  assert.equal(p.title, "ProStand Mixer");
  assert.equal(p.brand, "ChefPro");
  assert.equal(p.price, 249);
  assert.equal(p.compareAtPrice, 299);
  assert.equal(p.discountPercent, 16.72);
  assert.equal(p.currency, "EUR");
  assert.equal(p.availability, "in_stock");
  assert.equal(p.ratingValue, 4.7);
  assert.equal(p.reviewCount, 88);
  assert.deepEqual(p.categories, ["Kitchen", "Mixers"]);
});

test("parseProductHtml extracts JSON-LD ProductGroup with hasVariant entries", () => {
  const html = `<script type="application/ld+json">{
    "@context": "https://schema.org",
    "@type": "ProductGroup",
    "name": "Merino Tee",
    "brand": "WoolCraft",
    "hasVariant": [
      { "@type": "Product", "name": "Merino Tee S", "sku": "WT-S", "color": "Black", "size": "S", "offers": { "@type": "Offer", "price": "58.00", "priceCurrency": "USD", "availability": "https://schema.org/OutOfStock" } },
      { "@type": "Product", "name": "Merino Tee M", "sku": "WT-M", "color": "Black", "size": "M", "offers": { "@type": "Offer", "price": "58.00", "priceCurrency": "USD", "availability": "https://schema.org/InStock" } }
    ]
  }</script>`;
  const [p] = parseProductHtml(html, "https://woolcraft.example/tee");
  assert.equal(p.title, "Merino Tee");
  assert.equal(p.variants.length, 2);
  assert.equal(p.price, 58);
  assert.equal(p.availability, "in_stock");
  assert.equal(p.sku, "WT-S");
});

test("parseProductHtml handles AggregateOffer without inventing a fake discountPercent", () => {
  const html = `<script type="application/ld+json">{
    "@context": "https://schema.org",
    "@type": "Product",
    "name": "Modular Sofa",
    "offers": {
      "@type": "AggregateOffer",
      "lowPrice": "499.00",
      "highPrice": "1299.00",
      "priceCurrency": "USD",
      "availability": "https://schema.org/InStock"
    }
  }</script>`;
  const [p] = parseProductHtml(html, "https://sofa.example/modular");
  assert.equal(p.price, 499);
  assert.equal(p.compareAtPrice, null);
  assert.equal(p.discountPercent, null);
});

test("parseProductHtml skips malformed JSON-LD and falls back to OpenGraph + attribute-reversed meta", () => {
  const html = `<html><head>
    <script type="application/ld+json">{ broken json !!!</script>
    <meta content="product" property="og:type">
    <meta content="Studio Headphones" property="og:title">
    <meta content="199.95" property="product:price:amount">
    <meta content="249.95" property="product:original_price:amount">
    <meta content="GBP" property="product:price:currency">
    <meta content="in stock" property="product:availability">
    <meta content="HD-550" property="product:retailer_item_id">
    <meta content="/img/hd550.jpg" property="og:image">
  </head></html>`;
  const [p] = parseProductHtml(html, "https://audio.example/hd550");
  assert.equal(p.title, "Studio Headphones");
  assert.equal(p.price, 199.95);
  assert.equal(p.compareAtPrice, 249.95);
  assert.equal(p.discountPercent, 20);
  assert.equal(p.currency, "GBP");
  assert.equal(p.sku, "HD-550");
  assert.equal(p.images[0], "https://audio.example/img/hd550.jpg");
  assert.deepEqual(p.extractionSources, ["opengraph"]);
});

test("parseProductHtml extracts HTML Microdata and <del> compare-at price fallback", () => {
  const html = `<div itemscope itemtype="https://schema.org/Product">
    <h1 itemprop="name">Ergo Keyboard</h1>
    <span itemprop="brand">KeyLab</span>
    <span itemprop="sku">KL-88</span>
    <meta itemprop="priceCurrency" content="USD">
    <del>$149.00</del>
    <span class="sale-price" itemprop="price">$99.00</span>
    <link itemprop="availability" href="https://schema.org/PreOrder">
    <span itemprop="ratingValue">4.9</span>
    <span itemprop="reviewCount">140</span>
  </div>`;
  const [p] = parseProductHtml(html, "https://keylab.example/ergo");
  assert.equal(p.title, "Ergo Keyboard");
  assert.equal(p.price, 99);
  assert.equal(p.compareAtPrice, 149);
  assert.equal(p.discountPercent, 33.56);
  assert.equal(p.currency, "USD");
  assert.equal(p.availability, "preorder");
  assert.equal(p.ratingValue, 4.9);
  assert.equal(p.reviewCount, 140);
  assert.ok(p.extractionSources.includes("microdata"));
});

test("parseProductHtml uses currency fallback when structured product exists without price", () => {
  const html = `<html><head><meta property="og:type" content="product"><meta property="og:title" content="Desk Lamp"></head>
  <body><nav>$999 free ship</nav><div class="product-price">$42.50</div><footer>© 2026</footer></body></html>`;
  const [p] = parseProductHtml(html, "https://lamp.example/desk");
  assert.equal(p.price, 42.5);
  assert.equal(p.currency, "USD");
  assert.ok(p.extractionSources.includes("price-fallback"));
});

test("parseProductHtml returns empty array for non-product article mentioning dollar prices", () => {
  const html = `<html><head><title>How to budget $50 a week</title></head><body><h1>Blog Post</h1><p>Save $50 monthly.</p></body></html>`;
  assert.deepEqual(parseProductHtml(html, "https://blog.example/save-money"), []);
});

test("computeContentHash is deterministic and sensitive to price changes", () => {
  const base = { title: "X", brand: "B", sku: "S1", gtin: "", price: 10, compareAtPrice: null, currency: "USD", availability: "in_stock", canonicalUrl: "https://a.com/x" };
  assert.equal(computeContentHash(base), computeContentHash({ ...base }));
  assert.notEqual(computeContentHash(base), computeContentHash({ ...base, price: 9 }));
});

// 5. Price & stock diff alerts
test("applySnapshotDiff triggers alerts on threshold price drop and stock transitions", () => {
  const drop = applySnapshotDiff(
    { sku: "SKU-1", price: 80, availability: "in_stock" },
    { "sku-1": { price: 100, availability: "in_stock" } },
    { dropAlertThresholdPercent: 10 },
  );
  assert.equal(drop.direction, "price_drop");
  assert.equal(drop.priceChangeAmount, -20);
  assert.equal(drop.priceChangePercent, -20);
  assert.equal(drop.stockChanged, false);
  assert.equal(drop.alertTriggered, true);

  const minorDrop = applySnapshotDiff(
    { sku: "SKU-2", price: 98, availability: "in_stock" },
    { "SKU-2": { price: 100, availability: "in_stock" } },
    { dropAlertThresholdPercent: 5 },
  );
  assert.equal(minorDrop.direction, "price_drop");
  assert.equal(minorDrop.alertTriggered, false);

  const restock = applySnapshotDiff(
    { canonicalUrl: "https://shop.com/p/3", price: 50, availability: "in_stock" },
    { "https://shop.com/p/3": { price: 50, availability: "out_of_stock" } },
  );
  assert.equal(restock.direction, "unchanged");
  assert.equal(restock.stockChanged, true);
  assert.equal(restock.backInStock, true);
  assert.equal(restock.alertTriggered, true);

  const inc = applySnapshotDiff(
    { sku: "SKU-4", price: 110, availability: "out_of_stock" },
    { "SKU-4": { price: 100, availability: "in_stock" } },
  );
  assert.equal(inc.direction, "price_increase");
  assert.equal(inc.outOfStockAlert, true);
  assert.equal(inc.alertTriggered, true);

  const brandNew = applySnapshotDiff({ sku: "NEW", price: 10, availability: "in_stock" }, {});
  assert.equal(brandNew.direction, "new");
  assert.equal(brandNew.alertTriggered, false);
});

// 6. End-to-end pipeline, mock HTTP, deduplication & concurrency
test("runEcommercePipeline handles mock HTTP Shopify JSON + HTML + non-product + dedup + SSRF", async () => {
  const htmlProduct = `<script type="application/ld+json">{"@type":"Product","name":"Mug","sku":"MUG-1","offers":{"@type":"Offer","price":"15.00","priceCurrency":"USD","availability":"InStock"}}</script>`;
  const mockFetch = async (url) => {
    if (url.endsWith("/products.json")) {
      return new Response(
        JSON.stringify({ products: [{ title: "Bottle", handle: "bottle", vendor: "Hydra", variants: [{ sku: "B-1", price: "25.00", available: true }] }] }),
        { status: 200, headers: { "content-type": "application/json" } },
      );
    }
    if (url.includes("/mug")) return new Response(htmlProduct, { status: 200, headers: { "content-type": "text/html" } });
    if (url.includes("/blog")) return new Response("<html><title>News</title><p>$10 info</p></html>", { status: 200, headers: { "content-type": "text/html" } });
    return new Response("Not Found", { status: 404 });
  };

  const res = await runEcommercePipeline(
    {
      urls: [
        "https://store.example/products.json",
        "https://store.example/mug",
        "https://store.example/blog",
        "https://store.example/missing",
        "http://127.0.0.1/secret",
      ],
      rawPages: [{ url: "https://store.example/mug", format: "html", body: htmlProduct }],
      previousSnapshot: { "B-1": { price: 30, availability: "in_stock" } },
    },
    { fetchImpl: mockFetch },
  );

  assert.equal(res.products.length, 2); // Mug (deduped) + Bottle
  assert.equal(res.deduplicatedCount, 1);
  assert.equal(res.errors.length, 2); // 404 + SSRF
  const bottle = res.products.find((p) => p.sku === "B-1");
  assert.equal(bottle.diff.alertTriggered, true);
  assert.match(bottle.tokenOptimizedMarkdown, /ALERT: price_drop/);
});

test("mapWithConcurrency enforces concurrency ceiling and preserves result order", async () => {
  let active = 0;
  let peak = 0;
  const out = await mapWithConcurrency([1, 2, 3, 4, 5], 2, async (n) => {
    active += 1;
    peak = Math.max(peak, active);
    await new Promise((r) => setTimeout(r, 10));
    active -= 1;
    return n * 3;
  });
  assert.deepEqual(out, [3, 6, 9, 12, 15]);
  assert.ok(peak <= 2);
});

// 7. Honest PPE billing, charge limit stop, Apify REST client & DEFAULT_LOCAL_INPUT smoke
test("runEcommerceExtractor charges only valid products and halts cleanly on eventChargeLimitReached", async () => {
  const charges = [];
  const pushed = [];
  const summary = await runEcommerceExtractor(DEFAULT_LOCAL_INPUT, {
    pushData: async (p) => pushed.push(p),
    charge: async (ev) => {
      charges.push(ev);
      return { eventChargeLimitReached: false };
    },
    log: { info() {}, warn() {} },
  });
  assert.equal(summary.products.length, 2);
  assert.equal(summary.chargedCount, 2);
  assert.equal(pushed.length, 2);
  assert.equal(charges.every((c) => c.eventName === CHARGE_EVENT_NAME && c.count === 1), true);
  assert.equal(summary.products[0].diff.alertTriggered, true);
  assert.equal(summary.products[1].diff.backInStock, true);

  // Limit stop after 1st product
  const limited = await runEcommerceExtractor(DEFAULT_LOCAL_INPUT, {
    charge: async () => ({ eventChargeLimitReached: true }),
    log: { info() {}, warn() {} },
  });
  assert.equal(limited.limitReached, true);
  assert.equal(limited.chargedCount, 1);

  // Non-product / SSRF-only runs never charge
  const uncharged = await runEcommerceExtractor(
    {
      rawPages: [{ url: "https://blog.example/a", body: "<html><p>Hello world $5</p></html>" }],
      urls: ["http://169.254.169.254/latest/meta-data"],
    },
    {
      charge: async () => {
        throw new Error("Must never charge!");
      },
      log: { info() {}, warn() {} },
    },
  );
  assert.equal(uncharged.products.length, 0);
  assert.equal(uncharged.chargedCount, 0);
});

test("createApifyRestClient sends Authorization header and idempotency-key on charge", async () => {
  const seen = [];
  const client = createApifyRestClient(
    {
      APIFY_API_BASE_URL: "https://api.apify.com",
      APIFY_TOKEN: "tok_ecom_42",
      APIFY_DEFAULT_KEY_VALUE_STORE_ID: "kvs_e",
      APIFY_DEFAULT_DATASET_ID: "ds_e",
      APIFY_ACTOR_RUN_ID: "run_e",
    },
    async (url, init) => {
      seen.push({ url, init });
      if (url.endsWith("/INPUT")) return new Response(JSON.stringify({ urls: ["https://shop.example/p"] }), { status: 200 });
      if (url.endsWith("/charge")) return new Response(JSON.stringify({ data: { chargedCount: 1, eventChargeLimitReached: false } }), { status: 200 });
      return new Response("{}", { status: 201 });
    },
  );
  assert.equal(client.isCloud, true);
  assert.deepEqual(await client.getInput(), { urls: ["https://shop.example/p"] });
  await client.pushData({ title: "Widget" });
  const c = await client.charge({ eventName: CHARGE_EVENT_NAME, count: 1 });
  assert.equal(c.chargedEventCount, 1);
  assert.equal(seen[2].init.headers.Authorization, "Bearer tok_ecom_42");
  assert.ok(seen[2].init.headers["idempotency-key"].length > 10);
});

test("runEcommerceExtractor rejects empty input clearly", async () => {
  await assert.rejects(() => runEcommerceExtractor({}), /Provide at least one target/);
});
