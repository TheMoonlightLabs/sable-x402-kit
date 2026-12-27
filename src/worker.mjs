import {
  buildWellKnownManifest,
  createX402Guard,
  simulatePricing,
} from './x402.mjs';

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
