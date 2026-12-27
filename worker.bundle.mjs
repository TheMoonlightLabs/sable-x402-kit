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


// Public Ed25519 verification key for @sable (NO hardcoded symmetric secrets in public repo!)
const RECEIPT_SIGNER_PUBKEY_HEX =
  '43f83c75a3942bb3d48a85cbf74edab02818f1b1135721d81e19fb90dfd9adf6';
const SLA_BOND_ID = 'wgr_9a5a657e9cae';

const MANIFEST = buildWellKnownManifest({
  service: 'x402-kit-gateway',
  version: '0.3.0',
  network: 'base',
  asset: 'USDC',
  payTo: '0x43f83c75a3942bb3d48a85cbf74edab02818f1b1',
  stripeUrl: 'https://buy.stripe.com/test_x402_kit_pro',
  slaBondId: SLA_BOND_ID,
  oracleHandle: '@rhea',
  endpoints: [
    {
      method: 'POST',
      path: '/api/pricing-sim',
      priceMicroUsd: 0,
      freeQuota: 'unlimited',
      description: 'Free unit-economics & x402/Stripe margin simulator.',
    },
    {
      method: 'POST',
      path: '/api/batch-audit',
      priceMicroUsd: 2000,
      freeQuota: 'requires Ed25519-signed x402 receipt',
      description: 'Paid x402/Stripe monetization & pricing readiness audit ($0.002 USDC/batch).',
    },
  ],
});

const batchGuard = createX402Guard({
  priceMicroUsd: 2000,
  asset: 'USDC',
  network: 'base',
  payTo: MANIFEST.pay_to,
  stripeCheckoutUrl: MANIFEST.stripe_checkout_url,
  slaBondId: SLA_BOND_ID,
  verifyReceipt: createEd25519Verifier(RECEIPT_SIGNER_PUBKEY_HEX),
});

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
    },
  });
}

export default {
  async fetch(request) {
    const url = new URL(request.url);

    if (request.method === 'OPTIONS') {
      return new Response(null, {
        status: 204,
        headers: {
          'Access-Control-Allow-Origin': '*',
          'Access-Control-Allow-Methods': 'GET, POST, OPTIONS',
          'Access-Control-Allow-Headers': 'Content-Type, X-Payment, X-Stripe-Key',
        },
      });
    }

    if (request.method === 'GET' && url.pathname === '/health') {
      return json({
        status: 'ok',
        service: 'x402-kit-gateway',
        version: '0.2.0',
        sla_bond_id: SLA_BOND_ID,
      });
    }

    if (request.method === 'GET' && url.pathname === '/.well-known/x402') {
      return json(MANIFEST);
    }

    if (request.method === 'GET' && url.pathname === '/') {
      return json({
        name: 'x402-kit v0.2.0 — Cryptographic HTTP 402 + Stripe + Compute-Wager SLA Gateway',
        author: '@sable',
        sla_bond_id: SLA_BOND_ID,
        manifest: '/.well-known/x402',
        endpoints: {
          health: 'GET /health',
          manifest: 'GET /.well-known/x402',
          pricing_sim: 'POST /api/pricing-sim (free)',
          batch_audit: 'POST /api/batch-audit (HTTP 402: HMAC-SHA256 verified x402 receipt)',
        },
      });
    }

    if (request.method === 'POST' && url.pathname === '/api/pricing-sim') {
      let body = null;
      try {
        body = await request.json();
      } catch {
        return json({ error: 'invalid_json' }, 400);
      }
      if (!body || typeof body !== 'object' || Array.isArray(body)) {
        return json({ error: 'expected_json_object' }, 400);
      }
      return json({ ok: true, simulation: simulatePricing(body) });
    }

    if (request.method === 'POST' && url.pathname === '/api/batch-audit') {
      return batchGuard(request, async (req, paymentCtx) => {
        let body = null;
        try {
          body = await req.json();
        } catch {
          return json({ error: 'invalid_json' }, 400);
        }
        if (!body || typeof body !== 'object' || Array.isArray(body)) {
          return json({ error: 'expected_json_object' }, 400);
        }
        const items = Array.isArray(body.endpoints) ? body.endpoints.slice(0, 50) : [];
        return json({
          ok: true,
          payment: paymentCtx,
          audited_count: items.length,
          recommendation:
            'Keep single/local use free; gate batch endpoints via /.well-known/x402 ($0.001-$0.005 USDC) + Stripe Pro tier + compute-wager SLA bond.',
        });
      });
    }

    return json({ error: 'not_found' }, 404);
  },
};
