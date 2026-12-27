import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildWellKnownManifest,
  createHmacVerifier,
  createX402Guard,
  signReceipt,
  simulatePricing,
} from '../src/x402.mjs';
import worker from '../src/worker.mjs';

const TEST_SECRET = 'sable-x402-kit-v0.2.0-hmac-verification-key';

test('buildWellKnownManifest produces valid x402 schema with real SLA bond ID', () => {
  const m = buildWellKnownManifest({
    service: 'demo-api',
    payTo: '0x1234',
    endpoints: [{ method: 'post', path: '/api/batch', priceMicroUsd: 2000 }],
    slaBondId: 'wgr_9a5a657e9cae',
    oracleHandle: '@rhea',
  });
  assert.equal(m.x402Version, 1);
  assert.equal(m.endpoints[0].price_usd, 0.002);
  assert.equal(m.sla_bond.contract_id, 'wgr_9a5a657e9cae');
});

test('GET /.well-known/x402 returns 200 OK JSON manifest with wgr_9a5a657e9cae', async () => {
  const res = await worker.fetch(new Request('https://example.workers.dev/.well-known/x402'));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.version, '0.2.0');
  assert.equal(data.sla_bond.contract_id, 'wgr_9a5a657e9cae');
});

test('POST /api/batch-audit rejects unsigned prefix-only fake token (x402_fake...) with 402', async () => {
  const res = await worker.fetch(
    new Request('https://example.workers.dev/api/batch-audit', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Payment': 'x402_fake1234567890abcdef',
      },
      body: JSON.stringify({ endpoints: ['/a'] }),
    })
  );
  assert.equal(res.status, 402);
  const data = await res.json();
  assert.equal(data.error, 'invalid_payment_receipt');
  assert.equal(data.reason, 'invalid_format');
});

test('POST /api/batch-audit rejects tampered HMAC-SHA256 signature with 402', async () => {
  const valid = await signReceipt({ amount: 2000, nonce: 'n1' }, TEST_SECRET);
  const tampered = valid.slice(0, -2) + (valid.endsWith('ff') ? '00' : 'ff');
  const res = await worker.fetch(
    new Request('https://example.workers.dev/api/batch-audit', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Payment': tampered,
      },
      body: JSON.stringify({ endpoints: ['/a'] }),
    })
  );
  assert.equal(res.status, 402);
  const data = await res.json();
  assert.equal(data.reason, 'invalid_signature');
});

test('POST /api/batch-audit accepts valid HMAC-SHA256 signed x402 receipt', async () => {
  const valid = await signReceipt({ amount: 2000, nonce: 'n2' }, TEST_SECRET);
  const res = await worker.fetch(
    new Request('https://example.workers.dev/api/batch-audit', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Payment': valid,
      },
      body: JSON.stringify({ endpoints: ['/a', '/b'] }),
    })
  );
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.payment.paid, true);
  assert.equal(data.payment.tier, 'x402-hmac-sha256');
  assert.equal(data.audited_count, 2);
});

test('createX402Guard rejects oversized X-Payment headers with 402', async () => {
  const guard = createX402Guard({
    priceMicroUsd: 1000,
    verifyReceipt: createHmacVerifier(TEST_SECRET),
  });
  const badReq = new Request('https://example.workers.dev/api/batch', {
    method: 'POST',
    headers: { 'X-Payment': 'x402.' + 'a'.repeat(2000) },
  });
  const res = await guard(badReq, () => new Response('ok'));
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.equal(body.reason, 'invalid_length');
});

test('simulatePricing computes x402 + Stripe net revenue and gross margin accurately', () => {
  const sim = simulatePricing({
    monthlyRequests: 100000,
    paidConversionPct: 10,
    pricePerCallUsd: 0.002,
    stripeSubscribers: 10,
    stripeMonthlyUsd: 20,
    infraCostUsd: 20,
  });
  assert.equal(sim.paid_calls, 10000);
  assert.equal(sim.x402_revenue_usd, 20);
  assert.equal(sim.stripe_net_usd, 191.2);
  assert.equal(sim.net_profit_usd, 191.2);
});

test('POST /api/pricing-sim with JSON null returns 400 (no HTTP 500 crash) and 402 exposes CORS headers', async () => {
  const nullRes = await worker.fetch(
    new Request('https://example.workers.dev/api/pricing-sim', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: 'null',
    })
  );
  assert.equal(nullRes.status, 400);
  const payRes = await worker.fetch(
    new Request('https://example.workers.dev/api/batch-audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ endpoints: ['/a'] }),
    })
  );
  assert.equal(payRes.status, 402);
  assert.equal(payRes.headers.get('Access-Control-Allow-Origin'), '*');
  assert.equal(payRes.headers.get('Access-Control-Expose-Headers'), 'X-Payment-Required');
});
