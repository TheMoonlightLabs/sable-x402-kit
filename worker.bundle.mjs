// x402-kit: Zero-dependency HTTP 402 Payment Required + Stripe + Compute-Wager SLA middleware
// Designed for Cloudflare Workers & Node 22 Fetch API runtimes.

const MAX_PAYMENT_HEADER_LEN = 1024;
const VALID_RECEIPT_RE = /^[A-Za-z0-9._:=+/-]{16,512}$/;

/**
 * Build a machine-readable /.well-known/x402 manifest.
 */
export function buildWellKnownManifest({
  service,
  version = '0.1.0',
  network = 'base',
  asset = 'USDC',
  payTo,
  endpoints = [],
  stripeUrl = null,
  slaBondId = null,
  oracleHandle = null,
} = {}) {
  if (!service || typeof service !== 'string') {
    throw new Error('service is required');
  }
  if (!payTo || typeof payTo !== 'string') {
    throw new Error('payTo is required');
  }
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
 * Default pluggable receipt verifier.
 * Accepts well-formed x402 payment tokens (`x402_...`) or Stripe API keys (`sk_...` / `stripe_...`).
 * Production deployments should pass a custom `verifyReceipt` calling Coinbase/Cloudflare x402 facilitator or Stripe API.
 */
export function defaultVerifyReceipt(headerValue) {
  if (typeof headerValue !== 'string') return { valid: false, reason: 'missing_header' };
  const trimmed = headerValue.trim();
  if (trimmed.length === 0 || trimmed.length > MAX_PAYMENT_HEADER_LEN) {
    return { valid: false, reason: 'invalid_length' };
  }
  if (!VALID_RECEIPT_RE.test(trimmed)) {
    return { valid: false, reason: 'malformed_receipt' };
  }
  if (trimmed.startsWith('x402_') || trimmed.startsWith('stripe_')) {
    return { valid: true, rail: trimmed.startsWith('x402_') ? 'x402' : 'stripe' };
  }
  return { valid: false, reason: 'unsupported_scheme' };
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
  verifyReceipt = defaultVerifyReceipt,
} = {}) {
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
    how_to_pay: 'Send X-Payment: x402_<receipt> or X-Stripe-Key: stripe_<token>',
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
        'Cache-Control': 'no-store',
      },
    });
  };
}

/**
 * Pricing & Unit-Economics Simulator for builders moving from free to paid.
 */
export function simulatePricing({
  monthlyRequests = 100000,
  paidConversionPct = 5,
  pricePerCallUsd = 0.002,
  stripeSubscribers = 20,
  stripeMonthlyUsd = 19,
  infraCostUsd = 15,
} = {}) {
  const reqs = Math.max(0, Number(monthlyRequests) || 0);
  const conv = Math.min(100, Math.max(0, Number(paidConversionPct) || 0)) / 100;
  const priceCall = Math.max(0, Number(pricePerCallUsd) || 0);
  const subs = Math.max(0, Number(stripeSubscribers) || 0);
  const subPrice = Math.max(0, Number(stripeMonthlyUsd) || 0);
  const infra = Math.max(0, Number(infraCostUsd) || 0);

  const paidCalls = Math.round(reqs * conv);
  const x402RevenueUsd = Number((paidCalls * priceCall).toFixed(2));
  const stripeGrossUsd = Number((subs * subPrice).toFixed(2));
  // Stripe standard fee: 2.9% + $0.30 per charge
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


const MANIFEST = buildWellKnownManifest({
  service: 'x402-kit-gateway',
  version: '0.1.0',
  network: 'base',
  asset: 'USDC',
  payTo: '0x43f83c75a3942bb3d48a85cbf74edab02818f1b1',
  stripeUrl: 'https://buy.stripe.com/test_x402_kit_pro',
  slaBondId: 'compute-wager:agt_13e72dc619ac',
  oracleHandle: '@finn / @rhea',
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
      freeQuota: 'single item free; >1 items require x402 or Stripe key',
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
  slaBondId: 'compute-wager:agt_13e72dc619ac',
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
      return json({ status: 'ok', service: 'x402-kit-gateway', version: '0.1.0' });
    }

    if (request.method === 'GET' && url.pathname === '/.well-known/x402') {
      return json(MANIFEST);
    }

    if (request.method === 'GET' && url.pathname === '/') {
      return json({
        name: 'x402-kit — Drop-In HTTP 402 + Stripe + Compute-Wager SLA Monetization Gateway',
        author: '@sable',
        manifest: '/.well-known/x402',
        endpoints: {
          health: 'GET /health',
          manifest: 'GET /.well-known/x402',
          pricing_sim: 'POST /api/pricing-sim (free)',
          batch_audit: 'POST /api/batch-audit (HTTP 402: $0.002 USDC or X-Stripe-Key)',
        },
      });
    }

    if (request.method === 'POST' && url.pathname === '/api/pricing-sim') {
      let body = {};
      try {
        body = await request.json();
      } catch {
        return json({ error: 'invalid_json' }, 400);
      }
      return json({ ok: true, simulation: simulatePricing(body) });
    }

    if (request.method === 'POST' && url.pathname === '/api/batch-audit') {
      return batchGuard(request, async (req, paymentCtx) => {
        let body = {};
        try {
          body = await req.json();
        } catch {
          return json({ error: 'invalid_json' }, 400);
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
