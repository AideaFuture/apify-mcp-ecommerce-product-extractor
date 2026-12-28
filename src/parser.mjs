/**
 * Dual-engine e-commerce product extractor:
 * 1. Shopify public storefront JSON (`/products.json`, `/products/<handle>.json`)
 * 2. Universal HTML product extraction (JSON-LD -> OpenGraph/Meta -> Microdata -> Currency fallback)
 * Zero external dependencies — pure Node.js 20+ ESM.
 */

import crypto from "node:crypto";

const NAMED_ENTITIES = {
  amp: "&",
  lt: "<",
  gt: ">",
  quot: '"',
  apos: "'",
  nbsp: " ",
  euro: "€",
  pound: "£",
  yen: "¥",
  copy: "©",
  reg: "®",
  trade: "™",
  ndash: "–",
  mdash: "—",
};

export function decodeHtmlEntities(input) {
  return String(input ?? "").replace(/&(#x[0-9a-f]+|#\d+|[a-z]+);/gi, (match, code) => {
    const lower = code.toLowerCase();
    if (NAMED_ENTITIES[lower] !== undefined) return NAMED_ENTITIES[lower];
    if (lower.startsWith("#x")) {
      const cp = parseInt(lower.slice(2), 16);
      return Number.isFinite(cp) ? String.fromCodePoint(cp) : match;
    }
    if (lower.startsWith("#")) {
      const cp = parseInt(lower.slice(1), 10);
      return Number.isFinite(cp) ? String.fromCodePoint(cp) : match;
    }
    return match;
  });
}

function cleanText(raw, maxLen = 500) {
  const s = decodeHtmlEntities(String(raw ?? "").replace(/<[^>]+>/g, " "))
    .replace(/\s+/g, " ")
    .trim();
  if (!s) return null;
  return s.length > maxLen ? s.slice(0, maxLen).trim() : s;
}

function roundMoney(num) {
  return Math.round(num * 100) / 100;
}

export function detectCurrency(raw, hint = null) {
  if (hint && /^[A-Za-z]{3}$/.test(String(hint).trim())) {
    return String(hint).trim().toUpperCase();
  }
  const s = String(raw ?? "").trim();
  if (!s) return null;
  if (/CN¥|RMB|\bCNY\b/i.test(s)) return "CNY";
  if (/CA\$|\bCAD\b/i.test(s)) return "CAD";
  if (/AU\$|A\$|\bAUD\b/i.test(s)) return "AUD";
  if (/HK\$|\bHKD\b/i.test(s)) return "HKD";
  if (/US\$|\bUSD\b|\$/i.test(s)) return "USD";
  if (/€|\bEUR\b/i.test(s)) return "EUR";
  if (/£|\bGBP\b/i.test(s)) return "GBP";
  if (/¥|￥|\bJPY\b/i.test(s)) return "JPY";
  if (/₹|\bINR\b/i.test(s)) return "INR";
  if (/₩|\bKRW\b/i.test(s)) return "KRW";
  if (/\bCHF\b/i.test(s)) return "CHF";
  const isoMatch = s.match(/\b(USD|EUR|GBP|JPY|CNY|CAD|AUD|NZD|CHF|SEK|NOK|DKK|SGD|HKD|KRW|INR|BRL|MXN|PLN)\b/i);
  return isoMatch ? isoMatch[1].toUpperCase() : null;
}

/**
 * Parse numeric price strings including US (`$1,299.99`), EU (`€1.299,99`), and plain (`79.95`).
 */
export function parsePriceValue(raw) {
  if (typeof raw === "number") {
    return Number.isFinite(raw) && raw >= 0 ? roundMoney(raw) : null;
  }
  const s = String(raw ?? "").trim();
  if (!s) return null;

  const numMatch = s.match(/\d[\d.,\s\u00a0]*/);
  if (!numMatch) return null;
  let token = numMatch[0].replace(/[\s\u00a0]+/g, "").replace(/[.,]+$/, "");
  if (!token) return null;

  const lastComma = token.lastIndexOf(",");
  const lastDot = token.lastIndexOf(".");

  if (lastComma !== -1 && lastDot !== -1) {
    if (lastComma > lastDot) {
      // EU format: `1.299,99`
      token = token.replace(/\./g, "").replace(",", ".");
    } else {
      // US format: `1,299.99`
      token = token.replace(/,/g, "");
    }
  } else if (lastComma !== -1) {
    const afterComma = token.length - lastComma - 1;
    if (afterComma === 1 || afterComma === 2) {
      token = token.replace(",", ".");
    } else {
      token = token.replace(/,/g, "");
    }
  } else if (lastDot !== -1) {
    const dotCount = (token.match(/\./g) || []).length;
    const afterDot = token.length - lastDot - 1;
    if (dotCount > 1) {
      token = token.replace(/\./g, "");
    } else if (afterDot === 3 && token.length > 4) {
      // Likely thousands separator e.g. `1.299` in EU stores
      token = token.replace(/\./g, "");
    }
  }

  const parsed = Number(token);
  if (!Number.isFinite(parsed) || parsed < 0) return null;
  return roundMoney(parsed);
}

/**
 * Normalize stock availability to `in_stock` | `out_of_stock` | `preorder` | `unknown`.
 */
export function normalizeAvailability(raw) {
  if (raw === true) return "in_stock";
  if (raw === false) return "out_of_stock";
  const s = String(raw ?? "").trim().toLowerCase();
  if (!s) return "unknown";
  if (/preorder|pre-order|pre_order|coming[\s_-]?soon|presale/.test(s)) return "preorder";
  if (/outofstock|out[\s_-]?of[\s_-]?stock|soldout|sold[\s_-]?out|discontinued|unavailable|\boos\b/.test(s)) {
    return "out_of_stock";
  }
  if (/instock|in[\s_-]?stock|available|limitedavailability|instoreonly|onlineonly|backorder/.test(s)) {
    return "in_stock";
  }
  return "unknown";
}

export function computeDiscountPercent(price, compareAtPrice) {
  if (
    typeof price !== "number" ||
    typeof compareAtPrice !== "number" ||
    !Number.isFinite(price) ||
    !Number.isFinite(compareAtPrice) ||
    compareAtPrice <= price ||
    compareAtPrice <= 0
  ) {
    return null;
  }
  return roundMoney(((compareAtPrice - price) / compareAtPrice) * 100);
}

export function computeContentHash(product) {
  const payload = JSON.stringify({
    title: product.title || "",
    brand: product.brand || "",
    sku: product.sku || "",
    gtin: product.gtin || "",
    price: product.price ?? null,
    compareAtPrice: product.compareAtPrice ?? null,
    currency: product.currency || "",
    availability: product.availability || "unknown",
    canonicalUrl: product.canonicalUrl || "",
  });
  return crypto.createHash("sha256").update(payload).digest("hex");
}

function toAbsUrl(candidate, baseUrl) {
  const s = String(candidate ?? "").trim();
  if (!s) return null;
  try {
    if (baseUrl) return new URL(s, baseUrl).toString();
    return new URL(s).toString();
  } catch {
    return s.startsWith("http") ? s : null;
  }
}

function uniqueStrings(list, max = 12) {
  const seen = new Set();
  const out = [];
  for (const item of list || []) {
    const val = typeof item === "string" ? item.trim() : "";
    if (!val || seen.has(val)) continue;
    seen.add(val);
    out.push(val);
    if (out.length >= max) break;
  }
  return out;
}

export function isValidProduct(record) {
  if (!record || !record.title) return false;
  return Boolean(
    record.price !== null ||
      record.sku ||
      record.gtin ||
      (record.availability && record.availability !== "unknown") ||
      (Array.isArray(record.variants) && record.variants.length > 0),
  );
}

function finalizeProduct(partial, sourceUrl) {
  const price = partial.price ?? null;
  let compareAtPrice = partial.compareAtPrice ?? null;
  if (price !== null && compareAtPrice !== null && compareAtPrice <= price) {
    compareAtPrice = null;
  }
  const product = {
    url: sourceUrl || partial.canonicalUrl || null,
    canonicalUrl: partial.canonicalUrl || sourceUrl || null,
    title: cleanText(partial.title, 300),
    brand: cleanText(partial.brand, 120),
    sku: cleanText(partial.sku, 120),
    gtin: cleanText(partial.gtin, 64),
    price,
    compareAtPrice,
    discountPercent: computeDiscountPercent(price, compareAtPrice),
    currency: partial.currency || null,
    availability: normalizeAvailability(partial.availability),
    variants: Array.isArray(partial.variants) ? partial.variants.slice(0, 100) : [],
    ratingValue:
      typeof partial.ratingValue === "number" && Number.isFinite(partial.ratingValue)
        ? Math.round(partial.ratingValue * 100) / 100
        : null,
    reviewCount:
      typeof partial.reviewCount === "number" && Number.isFinite(partial.reviewCount)
        ? Math.round(partial.reviewCount)
        : null,
    categories: uniqueStrings(partial.categories || [], 12),
    images: uniqueStrings((partial.images || []).map((u) => toAbsUrl(u, sourceUrl)).filter(Boolean), 12),
    description: cleanText(partial.description, 400),
    extractionSources: uniqueStrings(partial.extractionSources || [], 8),
  };
  if (!isValidProduct(product)) return null;
  product.contentHash = computeContentHash(product);
  return product;
}

// ----------------- Engine 1: Shopify Storefront JSON -----------------

export function isShopifyJsonPayload(data) {
  if (!data || typeof data !== "object") return false;
  if (Array.isArray(data.products) && data.products.some((p) => p && typeof p === "object" && Array.isArray(p.variants))) {
    return true;
  }
  if (data.product && typeof data.product === "object" && Array.isArray(data.product.variants)) {
    return true;
  }
  return false;
}

export function isShopifyJsonUrl(urlStr) {
  if (!urlStr) return false;
  try {
    const p = new URL(urlStr).pathname.toLowerCase();
    return /\/products\.json$/.test(p) || /\/products\/[^/]+\.json$/.test(p);
  } catch {
    return false;
  }
}

export function parseShopifyJson(rawJson, sourceUrl = "", currencyHint = null) {
  const data = typeof rawJson === "string" ? JSON.parse(rawJson) : rawJson;
  if (!isShopifyJsonPayload(data)) return [];

  const rawProducts = Array.isArray(data.products) ? data.products : [data.product];
  let origin = "";
  try {
    origin = sourceUrl ? new URL(sourceUrl).origin : "";
  } catch {
    origin = "";
  }

  const results = [];
  for (const p of rawProducts) {
    if (!p || typeof p !== "object") continue;
    const rawImages = Array.isArray(p.images) ? p.images : p.image ? [p.image] : [];
    const imageMap = new Map();
    const images = [];
    for (const img of rawImages) {
      const src = typeof img === "string" ? img : img?.src;
      if (src) {
        images.push(src);
        if (img?.id !== undefined) imageMap.set(img.id, src);
      }
    }

    const variants = (Array.isArray(p.variants) ? p.variants : []).map((v) => {
      const vPrice = parsePriceValue(v?.price);
      const vCompare = parsePriceValue(v?.compare_at_price);
      const vAvail = v?.available === undefined ? "unknown" : normalizeAvailability(v.available);
      const opts = [v?.option1, v?.option2, v?.option3].filter((o) => o && o !== "Default Title");
      const vImg =
        (v?.featured_image && (v.featured_image.src || v.featured_image)) ||
        (v?.image_id !== undefined ? imageMap.get(v.image_id) : null) ||
        null;
      return {
        id: v?.id !== undefined ? String(v.id) : null,
        title: cleanText(v?.title, 150),
        sku: cleanText(v?.sku, 120),
        gtin: cleanText(v?.barcode, 64),
        price: vPrice,
        compareAtPrice: vCompare !== null && vPrice !== null && vCompare > vPrice ? vCompare : null,
        discountPercent: computeDiscountPercent(vPrice, vCompare),
        availability: vAvail,
        options: opts,
        image: vImg ? toAbsUrl(vImg, origin || sourceUrl) : null,
      };
    });

    // Pick lowest available variant price, otherwise lowest priced variant.
    const availableWithPrice = variants.filter((v) => v.availability === "in_stock" && v.price !== null);
    const priced = availableWithPrice.length > 0 ? availableWithPrice : variants.filter((v) => v.price !== null);
    const chosenVariant =
      priced.length > 0 ? priced.reduce((min, v) => (v.price < min.price ? v : min), priced[0]) : variants[0] || null;

    const anyAvailable = variants.some((v) => v.availability === "in_stock");
    const allKnown = variants.length > 0 && variants.every((v) => v.availability !== "unknown");
    const availability = anyAvailable ? "in_stock" : allKnown ? "out_of_stock" : "unknown";

    const tags = Array.isArray(p.tags)
      ? p.tags
      : typeof p.tags === "string"
        ? p.tags.split(",").map((t) => t.trim()).filter(Boolean)
        : [];
    const categories = [p.product_type, ...tags].filter(Boolean);
    const canonicalUrl =
      origin && p.handle ? `${origin}/products/${encodeURIComponent(p.handle)}` : sourceUrl || null;

    const finalized = finalizeProduct(
      {
        canonicalUrl,
        title: p.title,
        brand: p.vendor,
        sku: chosenVariant?.sku || null,
        gtin: chosenVariant?.gtin || null,
        price: chosenVariant?.price ?? null,
        compareAtPrice: chosenVariant?.compareAtPrice ?? null,
        currency: detectCurrency(p.currency || chosenVariant?.currency, currencyHint || "USD"),
        availability,
        variants,
        categories,
        images,
        description: p.body_html,
        extractionSources: ["shopify-json"],
      },
      sourceUrl,
    );
    if (finalized) results.push(finalized);
  }
  return results;
}

// ----------------- Engine 2: Universal HTML Extractor -----------------

function parseAttributes(attrString) {
  const attrs = {};
  const re = /([a-zA-Z_:][a-zA-Z0-9_.:-]*)\s*=\s*(?:"([^"]*)"|'([^']*)'|([^\s"'=<>\`]+))/g;
  let m;
  while ((m = re.exec(attrString)) !== null) {
    attrs[m[1].toLowerCase()] = decodeHtmlEntities(m[2] ?? m[3] ?? m[4] ?? "");
  }
  return attrs;
}

function hasSchemaType(node, expectedTypes) {
  const t = node?.["@type"];
  if (!t) return false;
  const list = Array.isArray(t) ? t : [t];
  return list.some((item) => {
    const clean = String(item).replace(/^https?:\/\/schema\.org\//i, "").toLowerCase();
    return expectedTypes.includes(clean);
  });
}

function collectJsonLdNodes(node, bucket = { products: [], breadcrumbs: [] }) {
  if (!node || typeof node !== "object") return bucket;
  if (Array.isArray(node)) {
    for (const item of node) collectJsonLdNodes(item, bucket);
    return bucket;
  }
  if (Array.isArray(node["@graph"])) {
    collectJsonLdNodes(node["@graph"], bucket);
  }
  if (hasSchemaType(node, ["product", "productgroup"])) {
    bucket.products.push(node);
  } else if (hasSchemaType(node, ["breadcrumblist"])) {
    bucket.breadcrumbs.push(node);
  }
  return bucket;
}

function extractOfferInfo(rawOffers) {
  const offers = Array.isArray(rawOffers) ? rawOffers : rawOffers ? [rawOffers] : [];
  let bestPrice = null;
  let compareAtPrice = null;
  let currency = null;
  let availability = "unknown";
  const variantOffers = [];

  for (const offer of offers) {
    if (!offer || typeof offer !== "object") continue;
    if (hasSchemaType(offer, ["aggregateoffer"])) {
      const low = parsePriceValue(offer.lowPrice);
      const cur = detectCurrency(offer.priceCurrency || offer.lowPrice);
      if (low !== null && (bestPrice === null || low < bestPrice)) {
        bestPrice = low;
        if (cur) currency = cur;
      }
      const av = normalizeAvailability(offer.availability);
      if (availability === "unknown" || av === "in_stock") availability = av;
      continue;
    }

    const price = parsePriceValue(offer.price ?? offer.priceSpecification?.price);
    const cur = detectCurrency(offer.priceCurrency ?? offer.priceSpecification?.priceCurrency ?? offer.price);
    const av = normalizeAvailability(offer.availability);
    const specCompare = Array.isArray(offer.priceSpecification)
      ? offer.priceSpecification.find((ps) => /ListPrice|StrikethroughPrice/i.test(String(ps?.priceType || "")))?.price
      : null;
    const cmp = parsePriceValue(specCompare);

    if (price !== null && (bestPrice === null || (av === "in_stock" && availability !== "in_stock") || price < bestPrice)) {
      bestPrice = price;
      if (cmp !== null && cmp > price) compareAtPrice = cmp;
      if (cur) currency = cur;
    }
    if (av === "in_stock") availability = "in_stock";
    else if (availability === "unknown" && av !== "unknown") availability = av;

    if (price !== null || offer.sku) {
      variantOffers.push({
        id: null,
        title: cleanText(offer.name, 150),
        sku: cleanText(offer.sku, 120),
        gtin: cleanText(offer.gtin13 ?? offer.gtin12 ?? offer.gtin ?? offer.gtin14 ?? offer.gtin8, 64),
        price,
        compareAtPrice: cmp !== null && price !== null && cmp > price ? cmp : null,
        discountPercent: computeDiscountPercent(price, cmp),
        availability: av,
        options: [],
        image: null,
      });
    }
  }

  return { price: bestPrice, compareAtPrice, currency, availability, variantOffers };
}

function extractImagesFromJsonLd(rawImage) {
  const arr = Array.isArray(rawImage) ? rawImage : rawImage ? [rawImage] : [];
  const out = [];
  for (const item of arr) {
    if (typeof item === "string") out.push(item);
    else if (item && typeof item === "object" && (item.url || item.contentUrl)) {
      out.push(item.url || item.contentUrl);
    }
  }
  return out;
}

function parseJsonLd(html) {
  const bucket = { products: [], breadcrumbs: [] };
  const scriptRe = /<script\b[^>]*type\s*=\s*["']application\/ld\+json["'][^>]*>([\s\S]*?)<\/script>/gi;
  let m;
  while ((m = scriptRe.exec(html)) !== null) {
    const raw = m[1].trim();
    if (!raw) continue;
    try {
      const parsed = JSON.parse(raw);
      collectJsonLdNodes(parsed, bucket);
    } catch {
      // Malformed JSON-LD block — skip gracefully and continue with fallbacks.
    }
  }

  const categories = [];
  for (const bc of bucket.breadcrumbs) {
    const items = Array.isArray(bc.itemListElement) ? bc.itemListElement : [];
    for (const entry of items) {
      const name = typeof entry?.name === "string" ? entry.name : entry?.item?.name;
      if (name) categories.push(name);
    }
  }

  if (bucket.products.length === 0) return { data: null, categories };

  const node = bucket.products[0];
  const variants = [];
  let offerInfo = extractOfferInfo(node.offers);

  // Support ProductGroup with `hasVariant`.
  if (Array.isArray(node.hasVariant) && node.hasVariant.length > 0) {
    for (const hv of node.hasVariant) {
      if (!hv || typeof hv !== "object") continue;
      const vOffer = extractOfferInfo(hv.offers);
      variants.push({
        id: cleanText(hv["@id"], 120),
        title: cleanText(hv.name, 150),
        sku: cleanText(hv.sku, 120),
        gtin: cleanText(hv.gtin13 ?? hv.gtin12 ?? hv.gtin ?? hv.gtin14 ?? hv.gtin8, 64),
        price: vOffer.price,
        compareAtPrice: vOffer.compareAtPrice,
        discountPercent: computeDiscountPercent(vOffer.price, vOffer.compareAtPrice),
        availability: vOffer.availability,
        options: [hv.color, hv.size, hv.material].filter(Boolean).map(String),
        image: extractImagesFromJsonLd(hv.image)[0] || null,
      });
      if (
        vOffer.price !== null &&
        (offerInfo.price === null ||
          (vOffer.availability === "in_stock" && offerInfo.availability !== "in_stock") ||
          (vOffer.availability === "in_stock" && offerInfo.availability === "in_stock" && vOffer.price < offerInfo.price))
      ) {
        offerInfo = {
          ...offerInfo,
          price: vOffer.price,
          compareAtPrice: vOffer.compareAtPrice ?? offerInfo.compareAtPrice,
          currency: vOffer.currency || offerInfo.currency,
        };
      }
      if (vOffer.availability === "in_stock") {
        offerInfo.availability = "in_stock";
      } else if (offerInfo.availability === "unknown" && vOffer.availability !== "unknown") {
        offerInfo.availability = vOffer.availability;
      }
    }
  } else if (offerInfo.variantOffers.length > 1) {
    variants.push(...offerInfo.variantOffers);
  }

  const brandVal = typeof node.brand === "string" ? node.brand : node.brand?.name || node.manufacturer?.name || null;
  const ratingObj = node.aggregateRating && typeof node.aggregateRating === "object" ? node.aggregateRating : null;
  const ratingValue = ratingObj?.ratingValue !== undefined ? Number(ratingObj.ratingValue) : null;
  const reviewCount =
    ratingObj?.reviewCount !== undefined
      ? Number(ratingObj.reviewCount)
      : ratingObj?.ratingCount !== undefined
        ? Number(ratingObj.ratingCount)
        : null;

  return {
    data: {
      title: node.name || null,
      brand: brandVal,
      sku: node.sku || variants[0]?.sku || null,
      gtin: node.gtin13 ?? node.gtin12 ?? node.gtin ?? node.gtin14 ?? node.gtin8 ?? variants[0]?.gtin ?? null,
      price: offerInfo.price,
      compareAtPrice: offerInfo.compareAtPrice,
      currency: offerInfo.currency,
      availability: offerInfo.availability,
      variants,
      ratingValue: Number.isFinite(ratingValue) ? ratingValue : null,
      reviewCount: Number.isFinite(reviewCount) ? reviewCount : null,
      categories: node.category ? [node.category, ...categories] : categories,
      images: extractImagesFromJsonLd(node.image),
      canonicalUrl: typeof node.url === "string" ? node.url : null,
      description: node.description || null,
    },
    categories,
  };
}

function parseMetaTags(html) {
  const metas = {};
  const images = [];
  const metaRe = /<meta\b([^>]*)>/gi;
  let m;
  while ((m = metaRe.exec(html)) !== null) {
    const attrs = parseAttributes(m[1]);
    const key = (attrs.property || attrs.name || "").toLowerCase().trim();
    const content = attrs.content?.trim();
    if (!key || !content) continue;
    if (key === "og:image" || key === "og:image:secure_url") images.push(content);
    if (metas[key] === undefined) metas[key] = content;
  }

  let canonicalUrl = null;
  const linkRe = /<link\b([^>]*)>/gi;
  while ((m = linkRe.exec(html)) !== null) {
    const attrs = parseAttributes(m[1]);
    if (String(attrs.rel || "").toLowerCase().split(/\s+/).includes("canonical") && attrs.href) {
      canonicalUrl = attrs.href.trim();
      break;
    }
  }

  const rawPrice = metas["product:price:amount"] || metas["og:price:amount"] || metas["product:sale_price:amount"] || null;
  const rawCompare = metas["product:original_price:amount"] || metas["product:retailer_price:amount"] || null;
  const currency = detectCurrency(
    metas["product:price:currency"] || metas["og:price:currency"] || rawPrice,
  );
  const price = parsePriceValue(rawPrice);
  const compareAtPrice = parsePriceValue(rawCompare);
  const hasProductSignal = Boolean(
    price !== null ||
      metas["product:availability"] ||
      metas["og:availability"] ||
      metas["product:retailer_item_id"] ||
      /^product$/i.test(metas["og:type"] || ""),
  );

  return {
    hasData: hasProductSignal || images.length > 0 || Boolean(canonicalUrl),
    hasProductSignal,
    title: metas["og:title"] || metas["twitter:title"] || null,
    description: metas["og:description"] || metas.description || null,
    brand: metas["product:brand"] || metas["og:brand"] || null,
    sku: metas["product:retailer_item_id"] || metas["product:sku"] || null,
    gtin: metas["product:gtin"] || metas["product:ean"] || metas["product:upc"] || null,
    price,
    compareAtPrice,
    currency,
    availability: normalizeAvailability(metas["product:availability"] || metas["og:availability"]),
    images,
    canonicalUrl,
  };
}

function parseMicrodata(html) {
  const out = {
    hasSignal: false,
    title: null,
    brand: null,
    sku: null,
    gtin: null,
    price: null,
    currency: null,
    availability: "unknown",
    ratingValue: null,
    reviewCount: null,
    images: [],
  };

  const propRe = /<([a-z0-9]+)\b([^>]*\bitemprop\s*=\s*["']([^"']+)["'][^>]*)>(?:([\s\S]*?)<\/\1>)?/gi;
  let m;
  while ((m = propRe.exec(html)) !== null) {
    const attrs = parseAttributes(m[2]);
    const prop = m[3].toLowerCase().trim();
    const val = (attrs.content || attrs.href || attrs.src || cleanText(m[4], 300) || "").trim();
    if (!val) continue;

    if (prop === "price" && out.price === null) {
      const p = parsePriceValue(val);
      if (p !== null) {
        out.price = p;
        out.currency = out.currency || detectCurrency(val);
        out.hasSignal = true;
      }
    } else if (prop === "pricecurrency" && !out.currency) {
      out.currency = detectCurrency(val);
    } else if (prop === "sku" && !out.sku) {
      out.sku = val;
      out.hasSignal = true;
    } else if (/^gtin(?:8|12|13|14)?$/.test(prop) && !out.gtin) {
      out.gtin = val;
      out.hasSignal = true;
    } else if (prop === "availability" && out.availability === "unknown") {
      const av = normalizeAvailability(val);
      if (av !== "unknown") {
        out.availability = av;
        out.hasSignal = true;
      }
    } else if (prop === "name" && !out.title) {
      out.title = val;
    } else if (prop === "brand" && !out.brand) {
      out.brand = val;
    } else if (prop === "ratingvalue" && out.ratingValue === null) {
      const r = Number(val);
      if (Number.isFinite(r)) out.ratingValue = r;
    } else if ((prop === "reviewcount" || prop === "ratingcount") && out.reviewCount === null) {
      const rc = Number(val.replace(/[^\d]/g, ""));
      if (Number.isFinite(rc)) out.reviewCount = rc;
    } else if (prop === "image") {
      out.images.push(val);
    }
  }
  return out;
}

function parsePriceFallback(html) {
  const stripped = String(html || "")
    .replace(/<script\b[\s\S]*?<\/script>/gi, " ")
    .replace(/<style\b[\s\S]*?<\/style>/gi, " ")
    .replace(/<nav\b[\s\S]*?<\/nav>/gi, " ")
    .replace(/<footer\b[\s\S]*?<\/footer>/gi, " ");

  let compareAtPrice = null;
  const delRe = /<(?:del|s|strike)\b[^>]*>([\s\S]*?)<\/(?:del|s|strike)>/gi;
  let dm;
  while ((dm = delRe.exec(stripped)) !== null) {
    const text = cleanText(dm[1], 80) || "";
    if (/[$€£¥￥₹₩]|\b(?:USD|EUR|GBP|JPY|CNY|CAD|AUD)\b/i.test(text)) {
      const p = parsePriceValue(text);
      if (p !== null && p > 0) {
        compareAtPrice = p;
        break;
      }
    }
  }

  let price = null;
  let currency = null;
  const priceTagRe = /<([a-z0-9]+)\b[^>]*\b(?:class|id)\s*=\s*["'][^"']*(?:price|amount|cost)[^"']*["'][^>]*>([\s\S]*?)<\/\1>/gi;
  let pm;
  while ((pm = priceTagRe.exec(stripped)) !== null) {
    const text = cleanText(pm[2], 80) || "";
    if (/[$€£¥￥₹₩]|\b(?:USD|EUR|GBP|JPY|CNY|CAD|AUD)\b/i.test(text)) {
      const p = parsePriceValue(text);
      if (p !== null && p > 0) {
        price = p;
        currency = detectCurrency(text);
        break;
      }
    }
  }

  if (price === null) {
    const rawCurrencyMatch = stripped.match(/(?:US\$|CA\$|AU\$|CN¥|[$€£¥￥₹₩])\s?\d[\d.,\s]{0,12}/);
    if (rawCurrencyMatch) {
      price = parsePriceValue(rawCurrencyMatch[0]);
      currency = detectCurrency(rawCurrencyMatch[0]);
    }
  }

  return { price, compareAtPrice, currency };
}

function extractH1OrTitle(html) {
  const h1 = html.match(/<h1\b[^>]*>([\s\S]*?)<\/h1>/i);
  if (h1) {
    const t = cleanText(h1[1], 250);
    if (t) return t;
  }
  const titleTag = html.match(/<title\b[^>]*>([\s\S]*?)<\/title>/i);
  return titleTag ? cleanText(titleTag[1], 250) : null;
}

/**
 * Parse a product HTML page merging JSON-LD -> OpenGraph/Meta -> Microdata -> Currency fallback.
 * Returns array of 0 or 1 normalized product objects.
 */
export function parseProductHtml(html, sourceUrl = "") {
  const rawHtml = String(html ?? "");
  if (!rawHtml.trim()) return [];

  const { data: ld, categories: bcCats } = parseJsonLd(rawHtml);
  const og = parseMetaTags(rawHtml);
  const md = parseMicrodata(rawHtml);
  const fb = parsePriceFallback(rawHtml);

  const sources = [];
  if (ld) sources.push("json-ld");
  if (og.hasProductSignal) sources.push("opengraph");
  if (md.hasSignal) sources.push("microdata");

  // Only treat generic currency fallback as a valid source if we already have product signals
  // (prevents charging for blog posts or marketing pages mentioning "$50").
  const hasStructuredProduct = Boolean(ld || og.hasProductSignal || md.hasSignal);
  if (!hasStructuredProduct) return [];

  const price = ld?.price ?? og.price ?? md.price ?? fb.price ?? null;
  if (ld?.price == null && og.price == null && md.price == null && fb.price != null) {
    sources.push("price-fallback");
  }
  const compareAtPrice = ld?.compareAtPrice ?? og.compareAtPrice ?? fb.compareAtPrice ?? null;
  const currency = ld?.currency || og.currency || md.currency || fb.currency || null;
  const title = ld?.title || og.title || md.title || extractH1OrTitle(rawHtml);

  const finalized = finalizeProduct(
    {
      title,
      brand: ld?.brand || og.brand || md.brand || null,
      sku: ld?.sku || og.sku || md.sku || null,
      gtin: ld?.gtin || og.gtin || md.gtin || null,
      price,
      compareAtPrice,
      currency,
      availability:
        ld?.availability !== "unknown" && ld?.availability
          ? ld.availability
          : og.availability !== "unknown"
            ? og.availability
            : md.availability,
      variants: ld?.variants || [],
      ratingValue: ld?.ratingValue ?? md.ratingValue ?? null,
      reviewCount: ld?.reviewCount ?? md.reviewCount ?? null,
      categories: uniqueStrings([...(ld?.categories || []), ...bcCats], 12),
      images: uniqueStrings([...(ld?.images || []), ...(og.images || []), ...(md.images || [])], 12),
      canonicalUrl: toAbsUrl(og.canonicalUrl || ld?.canonicalUrl || sourceUrl, sourceUrl),
      description: ld?.description || og.description || null,
      extractionSources: sources,
    },
    sourceUrl,
  );

  return finalized ? [finalized] : [];
}
