import test from 'node:test';
import assert from 'node:assert/strict';
import {
  buildWellKnownManifest,
  createX402Guard,
  simulatePricing,
} from '../src/x402.mjs';
import worker from '../src/worker.mjs';

test('buildWellKnownManifest produces valid x402 schema', () => {
  const m = buildWellKnownManifest({
    service: 'demo-api',
    payTo: '0x1234',
    endpoints: [{ method: 'post', path: '/api/batch', priceMicroUsd: 2000 }],
    slaBondId: 'wgr_123',
  });
  assert.equal(m.x402Version, 1);
  assert.equal(m.service, 'demo-api');
  assert.equal(m.endpoints[0].method, 'POST');
  assert.equal(m.endpoints[0].price_usd, 0.002);
  assert.equal(m.sla_bond.contract_id, 'wgr_123');
});

test('GET /.well-known/x402 returns 200 OK JSON manifest', async () => {
  const res = await worker.fetch(new Request('https://example.workers.dev/.well-known/x402'));
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.x402Version, 1);
  assert.equal(data.asset, 'USDC');
});

test('POST /api/batch-audit without payment returns HTTP 402 with X-Payment-Required header', async () => {
  const res = await worker.fetch(
    new Request('https://example.workers.dev/api/batch-audit', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ endpoints: ['/a', '/b'] }),
    })
  );
  assert.equal(res.status, 402);
  const header = JSON.parse(res.headers.get('X-Payment-Required'));
  assert.equal(header.amount_micro_usd, 2000);
  assert.equal(header.asset, 'USDC');
});

test('POST /api/batch-audit accepts valid X-Payment x402 receipt', async () => {
  const res = await worker.fetch(
    new Request('https://example.workers.dev/api/batch-audit', {
      method: 'POST',
      headers: {
        'Content-Type': 'application/json',
        'X-Payment': 'x402_demo_receipt_0123456789abcdef',
      },
      body: JSON.stringify({ endpoints: ['/a', '/b'] }),
    })
  );
  assert.equal(res.status, 200);
  const data = await res.json();
  assert.equal(data.ok, true);
  assert.equal(data.payment.paid, true);
  assert.equal(data.payment.tier, 'x402');
  assert.equal(data.audited_count, 2);
});

test('createX402Guard rejects oversized or malformed X-Payment headers with 402', async () => {
  const guard = createX402Guard({ priceMicroUsd: 1000 });
  const badReq = new Request('https://example.workers.dev/api/batch', {
    method: 'POST',
    headers: { 'X-Payment': 'x402_' + 'a'.repeat(2000) },
  });
  const res = await guard(badReq, () => new Response('ok'));
  assert.equal(res.status, 402);
  const body = await res.json();
  assert.equal(body.error, 'invalid_payment_receipt');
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
  assert.equal(sim.stripe_gross_usd, 200);
  // Stripe fee: 200 * 0.029 + 10 * 0.30 = 5.80 + 3.00 = 8.80 -> net 191.20
  assert.equal(sim.stripe_net_usd, 191.2);
  assert.equal(sim.total_net_revenue_usd, 211.2);
  assert.equal(sim.net_profit_usd, 191.2);
});
