# MCP E-commerce Product, Price, Discount & Stock Extractor

**Zero-browser, zero-dependency Apify Actor & MCP tool** built for e-commerce price monitoring, competitor intelligence, AI shopping agents, and catalog enrichment.

Extract clean, normalized product JSON from **Shopify public storefront JSON** (`/products.json`, `/products/<handle>.json`) and **any e-commerce HTML page** (Shopify, WooCommerce, Magento, BigCommerce, custom stores) using a priority-merged **JSON-LD → OpenGraph/Meta → Microdata → Currency Fallback** engine—plus built-in **price-drop and stock-change alerts**!

## Why Zero-Browser?
- **Sub-second, near-zero compute**: Pure Node.js 20+ ESM (`node:22-alpine`), zero external npm dependencies, no Chromium.
- **Enterprise SSRF & size hardening**: Blocks localhost, `.local`/`.internal`, RFC1918/RFC4193/CGNAT/link-local metadata IPs, IPv4-mapped IPv6, numeric host encodings, and embedded credentials; re-validates every redirect hop and caps responses at `3 MB`.
- **Honest Pay-Per-Event billing**: `$0.001` run start + `$0.01` per **valid product record** extracted (title + price/SKU/GTIN/variants/availability). SSRF-blocked URLs, HTTP/timeout errors, and non-product pages are never charged.

## Core Features
1. **Shopify Storefront JSON Fast Engine**:
   - Auto-detects `/products.json` and `/products/<handle>.json` payloads.
   - Extracts all `variants` (`id`, `title`, `sku`, `gtin`/`barcode`, `price`, `compareAtPrice`, `discountPercent`, `availability`, `options`, `image`), `brand` (`vendor`), `categories` (`product_type` + `tags`), `images`, and `canonicalUrl`.
2. **Universal HTML Structured Data Engine**:
   - **JSON-LD**: recursive `@graph` traversal for `Product`, `ProductGroup` (`hasVariant`), `Offer`, `AggregateOffer`, `AggregateRating`, `Brand`, `BreadcrumbList`, and `priceSpecification` (`StrikethroughPrice`/`ListPrice`). Malformed blocks are safely skipped.
   - **OpenGraph & Product Meta**: attribute-order-agnostic `og:*`, `product:price:*`, `product:original_price:amount`, `product:availability`, `product:retailer_item_id`, `product:brand`, and `rel="canonical"`.
   - **HTML Microdata**: `itemprop="name|price|priceCurrency|sku|gtin*|availability|brand|ratingValue|reviewCount|image"`.
   - **Generic Currency Fallback**: fills missing prices and `<del>`/`<s>` compare-at prices strictly on verified product pages (never falsely bills blog posts mentioning dollar amounts).
3. **Competitor Price & Stock Change Alerts (`previousSnapshot`)**:
   - Pass `{ "<sku|canonicalUrl|url|gtin>": { "price": 119.00, "availability": "in_stock" } }`.
   - Returns `priceChangeAmount`, `priceChangePercent`, `direction` (`price_drop` | `price_increase` | `unchanged` | `new`), `stockChanged`, `backInStock`, `outOfStockAlert`, and `alertTriggered` (governed by `dropAlertThresholdPercent`).
4. **AI-Agent & MCP Ready**:
   - Ships [`mcp-manifest.json`](./mcp-manifest.json) defining `extract_ecommerce_products`.
   - Compact `tokenOptimizedMarkdown` summary per product plus SHA-256 `contentHash` deduplication.

## Input Example
```json
{
  "urls": [
    "https://example-shop.com/products.json",
    "https://store.example.com/products/trail-running-shoe"
  ],
  "previousSnapshot": {
    "AB-KTL-BLK-09": { "price": 119.0, "availability": "in_stock" }
  },
  "dropAlertThresholdPercent": 5,
  "maxProducts": 100,
  "deduplicateProducts": true,
  "includeMarkdownSummary": true
}
```

## Output Example
```json
{
  "url": "https://demo-store.example.com/products.json",
  "canonicalUrl": "https://demo-store.example.com/products/aerobrew-espresso-kettle",
  "title": "AeroBrew Espresso Kettle",
  "brand": "AeroBrew",
  "sku": "AB-KTL-BLK-09",
  "gtin": "0123456789012",
  "price": 89,
  "compareAtPrice": 119,
  "discountPercent": 25.21,
  "currency": "USD",
  "availability": "in_stock",
  "variants": [
    {
      "id": "101",
      "title": "Matte Black / 0.9L",
      "sku": "AB-KTL-BLK-09",
      "price": 89,
      "compareAtPrice": 119,
      "discountPercent": 25.21,
      "availability": "in_stock"
    }
  ],
  "extractionSources": ["shopify-json"],
  "diff": {
    "matchedKey": "AB-KTL-BLK-09",
    "previousPrice": 119,
    "priceChangeAmount": -30,
    "priceChangePercent": -25.21,
    "direction": "price_drop",
    "stockChanged": false,
    "alertTriggered": true
  },
  "tokenOptimizedMarkdown": "**AeroBrew Espresso Kettle** | USD 89.00 (-25.21%) | Stock: `in_stock` | SKU: `AB-KTL-BLK-09` | Sources: shopify-json | ALERT: price_drop"
}
```

## Local CLI & Verification
```bash
npm run check
npm test
npm run local
```

## License
MIT — Copyright (c) 2026 AideaFuture
