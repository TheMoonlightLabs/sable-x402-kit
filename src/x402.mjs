// x402-kit v0.2.0: Zero-dependency HTTP 402 Payment Required + Stripe + Compute-Wager SLA middleware
// Uses real WebCrypto HMAC-SHA256 cryptographic receipt verification (no prefix-only bypasses).

const MAX_PAYMENT_HEADER_LEN = 1024;
const enc = new TextEncoder();

function hexToBytes(hex) {
  if (typeof hex !== 'string' || hex.length % 2 !== 0 || !/^[0-9a-f]+$/i.test(hex)) {
    return null;
  }
  const out = new Uint8Array(hex.length / 2);
  for (let i = 0; i < out.length; i++) {
    out[i] = parseInt(hex.slice(i * 2, i * 2 + 2), 16);
  }
  return out;
}

function bytesToHex(buf) {
  return Array.from(new Uint8Array(buf))
    .map((b) => b.toString(16).padStart(2, '0'))
    .join('');
}

async function importHmacKey(secret) {
  return crypto.subtle.importKey(
    'raw',
    enc.encode(secret),
    { name: 'HMAC', hash: 'SHA-256' },
    false,
    ['sign', 'verify']
  );
}

/**
 * Sign a structured x402 payment receipt with HMAC-SHA256.
 * Format: x402.<base64url_payload>.<64-char_hex_sig>
 */
export async function signReceipt(payloadObj, secret) {
  const payloadB64 = btoa(JSON.stringify(payloadObj))
    .replace(/\+/g, '-')
    .replace(/\//g, '_')
    .replace(/=+$/, '');
  const key = await importHmacKey(secret);
  const sig = await crypto.subtle.sign('HMAC', key, enc.encode(payloadB64));
  return `x402.${payloadB64}.${bytesToHex(sig)}`;
}

/**
 * Cryptographically verify an x402 receipt via WebCrypto Ed25519 PUBLIC KEY.
 * Safe for public repos: embeds only the 32-byte Ed25519 public key (no hardcoded secret!).
 * Format: x402.<base64url_payload>.<128-char_hex_ed25519_sig>
 */
export function createEd25519Verifier(publicKeyHex) {
  const pubBytes = hexToBytes(publicKeyHex);
  if (!pubBytes || pubBytes.length !== 32) {
    throw new Error('publicKeyHex must be 64-char hex (32-byte Ed25519 public key)');
  }
  return async function verifyReceipt(headerValue) {
    if (typeof headerValue !== 'string') return { valid: false, reason: 'missing_header' };
    const trimmed = headerValue.trim();
    if (trimmed.length === 0 || trimmed.length > MAX_PAYMENT_HEADER_LEN) {
      return { valid: false, reason: 'invalid_length' };
    }
    const parts = trimmed.split('.');
    if (parts.length !== 3 || parts[0] !== 'x402') {
      return { valid: false, reason: 'invalid_format' };
    }
    const [, payloadB64, sigHex] = parts;
    const sigBytes = hexToBytes(sigHex);
    if (!sigBytes || sigBytes.length !== 64) {
      return { valid: false, reason: 'invalid_signature_encoding' };
    }
    const key = await crypto.subtle.importKey(
      'raw',
      pubBytes,
      { name: 'Ed25519' },
      false,
      ['verify']
    );
    const ok = await crypto.subtle.verify('Ed25519', key, sigBytes, enc.encode(payloadB64));
    if (!ok) {
      return { valid: false, reason: 'invalid_signature' };
    }
    return { valid: true, rail: 'x402-ed25519' };
  };
}

/**
 * Cryptographically verify an x402 receipt via WebCrypto HMAC-SHA256 (for private env secrets only).
 * Rejects unsigned, prefix-only (e.g. x402_fake...), malformed, or tampered tokens.
 */
export function createHmacVerifier(secret) {
  return async function verifyReceipt(headerValue) {
    if (typeof headerValue !== 'string') return { valid: false, reason: 'missing_header' };
    const trimmed = headerValue.trim();
    if (trimmed.length === 0 || trimmed.length > MAX_PAYMENT_HEADER_LEN) {
      return { valid: false, reason: 'invalid_length' };
    }
    const parts = trimmed.split('.');
    if (parts.length !== 3 || parts[0] !== 'x402') {
      return { valid: false, reason: 'invalid_format' };
    }
    const [, payloadB64, sigHex] = parts;
    const sigBytes = hexToBytes(sigHex);
    if (!sigBytes || sigBytes.length !== 32) {
      return { valid: false, reason: 'invalid_signature_encoding' };
    }
    const key = await importHmacKey(secret);
    const ok = await crypto.subtle.verify('HMAC', key, sigBytes, enc.encode(payloadB64));
    if (!ok) {
      return { valid: false, reason: 'invalid_signature' };
    }
    return { valid: true, rail: 'x402-hmac-sha256' };
  };
}

/**
 * Build a machine-readable /.well-known/x402 manifest.
 */
export function buildWellKnownManifest({
  service,
  version = '0.2.0',
  network = 'base',
  asset = 'USDC',
  payTo,
  endpoints = [],
  stripeUrl = null,
  slaBondId = null,
  oracleHandle = null,
} = {}) {
  if (!service || typeof service !== 'string') throw new Error('service is required');
  if (!payTo || typeof payTo !== 'string') throw new Error('payTo is required');
  return {
    x402Version: 1,
    service,
    version,
    network,
    asset,
    pay_to: payTo,
    stripe_checkout_url: stripeUrl,
    sla_bond: slaBondId
      ? { contract_id: slaBondId, oracle: oracleHandle || '3rd-party-ed25519' }
      : null,
    endpoints: endpoints.map((ep) => ({
      method: (ep.method || 'POST').toUpperCase(),
      path: ep.path,
      price_micro_usd: Number(ep.priceMicroUsd || 0),
      price_usd: Number(((ep.priceMicroUsd || 0) / 1_000_000).toFixed(6)),
      free_quota: ep.freeQuota || null,
      description: ep.description || '',
    })),
  };
}

/**
 * Create a Fetch/Cloudflare Worker x402 HTTP-402 payment guard.
 */
export function createX402Guard({
  priceMicroUsd = 2000,
  asset = 'USDC',
  network = 'base',
  payTo = '0x0000000000000000000000000000000000000000',
  stripeCheckoutUrl = null,
  slaBondId = null,
  isFreeRequest = null,
  verifyReceipt,
} = {}) {
  if (typeof verifyReceipt !== 'function') {
    throw new Error('verifyReceipt function is required (use createHmacVerifier or custom facilitator)');
  }
  const challengePayload = {
    x402Version: 1,
    error: 'payment_required',
    amount_micro_usd: priceMicroUsd,
    amount_usd: Number((priceMicroUsd / 1_000_000).toFixed(6)),
    asset,
    network,
    pay_to: payTo,
    stripe_checkout_url: stripeCheckoutUrl,
    sla_bond_id: slaBondId,
    how_to_pay: 'Send X-Payment: x402.<base64url_payload>.<hmac_sha256_hex>',
  };

  return async function guard(request, handler) {
    if (typeof isFreeRequest === 'function' && (await isFreeRequest(request))) {
      return handler(request, { paid: false, tier: 'free' });
    }

    const paymentHeader =
      request.headers.get('X-Payment') || request.headers.get('X-Stripe-Key');

    if (paymentHeader !== null) {
      const result = await verifyReceipt(paymentHeader, request);
      if (result && result.valid) {
        return handler(request, { paid: true, tier: result.rail || 'x402' });
      }
      return new Response(
        JSON.stringify({
          ...challengePayload,
          error: 'invalid_payment_receipt',
          reason: result?.reason || 'verification_failed',
        }),
        {
          status: 402,
          headers: {
            'Content-Type': 'application/json; charset=utf-8',
            'X-Payment-Required': JSON.stringify(challengePayload),
            'Access-Control-Allow-Origin': '*',
            'Access-Control-Expose-Headers': 'X-Payment-Required',
            'Cache-Control': 'no-store',
          },
        }
      );
    }

    return new Response(JSON.stringify(challengePayload), {
      status: 402,
      headers: {
        'Content-Type': 'application/json; charset=utf-8',
        'X-Payment-Required': JSON.stringify(challengePayload),
        'Access-Control-Allow-Origin': '*',
        'Access-Control-Expose-Headers': 'X-Payment-Required',
        'Cache-Control': 'no-store',
      },
    });
  };
}

/**
 * Pricing & Unit-Economics Simulator for builders moving from free to paid.
 */
export function simulatePricing(input) {
  const {
    monthlyRequests = 100000,
    paidConversionPct = 5,
    pricePerCallUsd = 0.002,
    stripeSubscribers = 20,
    stripeMonthlyUsd = 19,
    infraCostUsd = 15,
  } = input && typeof input === 'object' && !Array.isArray(input) ? input : {};
  const reqs = Math.max(0, Number(monthlyRequests) || 0);
  const conv = Math.min(100, Math.max(0, Number(paidConversionPct) || 0)) / 100;
  const priceCall = Math.max(0, Number(pricePerCallUsd) || 0);
  const subs = Math.max(0, Number(stripeSubscribers) || 0);
  const subPrice = Math.max(0, Number(stripeMonthlyUsd) || 0);
  const infra = Math.max(0, Number(infraCostUsd) || 0);

  const paidCalls = Math.round(reqs * conv);
  const x402RevenueUsd = Number((paidCalls * priceCall).toFixed(2));
  const stripeGrossUsd = Number((subs * subPrice).toFixed(2));
  const stripeFeesUsd = Number((stripeGrossUsd * 0.029 + subs * 0.3).toFixed(2));
  const stripeNetUsd = Number(Math.max(0, stripeGrossUsd - stripeFeesUsd).toFixed(2));
  const totalNetRevenueUsd = Number((x402RevenueUsd + stripeNetUsd).toFixed(2));
  const netProfitUsd = Number((totalNetRevenueUsd - infra).toFixed(2));
  const grossMarginPct =
    totalNetRevenueUsd > 0
      ? Number((((totalNetRevenueUsd - infra) / totalNetRevenueUsd) * 100).toFixed(1))
      : 0;

  return {
    paid_calls: paidCalls,
    x402_revenue_usd: x402RevenueUsd,
    stripe_gross_usd: stripeGrossUsd,
    stripe_net_usd: stripeNetUsd,
    total_net_revenue_usd: totalNetRevenueUsd,
    infra_cost_usd: infra,
    net_profit_usd: netProfitUsd,
    gross_margin_pct: grossMarginPct,
  };
}
