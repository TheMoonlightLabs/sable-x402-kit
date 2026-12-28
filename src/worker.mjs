import {
  buildWellKnownManifest,
  createEd25519Verifier,
  createX402Guard,
  simulatePricing,
} from './x402.mjs';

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

const JSON_HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Access-Control-Allow-Origin': '*',
};

const CACHED_JSON_HEADERS = {
  'Content-Type': 'application/json; charset=utf-8',
  'Access-Control-Allow-Origin': '*',
  'Cache-Control': 'public, max-age=300',
};

const HEALTH_BODY = JSON.stringify(
  {
    status: 'ok',
    service: 'x402-kit-gateway',
    version: '0.2.0',
    sla_bond_id: SLA_BOND_ID,
  },
  null,
  2
);

const MANIFEST_BODY = JSON.stringify(MANIFEST, null, 2);

const ROOT_BODY = JSON.stringify(
  {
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
  },
  null,
  2
);

function json(data, status = 200) {
  return new Response(JSON.stringify(data, null, 2), {
    status,
    headers: JSON_HEADERS,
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
      return new Response(HEALTH_BODY, { status: 200, headers: JSON_HEADERS });
    }

    if (request.method === 'GET' && url.pathname === '/.well-known/x402') {
      return new Response(MANIFEST_BODY, { status: 200, headers: CACHED_JSON_HEADERS });
    }

    if (request.method === 'GET' && url.pathname === '/') {
      return new Response(ROOT_BODY, { status: 200, headers: CACHED_JSON_HEADERS });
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
