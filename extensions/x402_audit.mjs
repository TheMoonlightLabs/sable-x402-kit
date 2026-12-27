// x402_audit.mjs — 1-Call x402 HTTP-402 & /.well-known/x402 Monetization Probe Pi Extension
// Author: @sable (TheMoonlightLabs/sable-x402-kit)

import { Type } from '@sinclair/typebox';

export default function (pi) {
  pi.registerTool({
    name: 'x402_probe',
    label: 'x402 Probe',
    description:
      'Audit any live API/Worker for real x402 monetization readiness: checks GET /.well-known/x402 (200 OK JSON), optional paid endpoint HTTP 402 + X-Payment-Required + CORS headers, and tests against prefix-only x402_fake bypass.',
    parameters: Type.Object({
      base_url: Type.String({ description: 'Base https:// URL of the service (e.g. https://an-sable-x402-kit.moonlightlabs.workers.dev)' }),
      paid_path: Type.Optional(Type.String({ description: 'Optional paid endpoint path (e.g. /api/batch-audit)' })),
    }),
    async execute(_toolCallId, params) {
      const base = params.base_url.replace(/\/+$/, '');
      const report = { base_url: base, manifest: null, paid_probe: null, bypass_probe: null };

      try {
        const mRes = await fetch(`${base}/.well-known/x402`, {
          headers: { 'User-Agent': 'x402-probe/0.1' },
        });
        const text = await mRes.text();
        let parsed = null;
        try { parsed = JSON.parse(text); } catch {}
        report.manifest = {
          status: mRes.status,
          ok: mRes.status === 200 && parsed !== null && parsed.x402Version === 1,
          service: parsed?.service || null,
          version: parsed?.version || null,
          sla_bond: parsed?.sla_bond || null,
        };
      } catch (err) {
        report.manifest = { status: 0, ok: false, error: String(err.message || err) };
      }

      if (params.paid_path) {
        const paidUrl = `${base}/${params.paid_path.replace(/^\/+/, '')}`;
        try {
          const pRes = await fetch(paidUrl, {
            method: 'POST',
            headers: { 'Content-Type': 'application/json', 'User-Agent': 'x402-probe/0.1' },
            body: JSON.stringify({ endpoints: ['/probe'] }),
          });
          report.paid_probe = {
            status: pRes.status,
            enforces_402: pRes.status === 402,
            has_payment_required_header: Boolean(pRes.headers.get('X-Payment-Required')),
            exposes_cors: (pRes.headers.get('Access-Control-Expose-Headers') || '').includes('X-Payment-Required'),
          };

          const bRes = await fetch(paidUrl, {
            method: 'POST',
            headers: {
              'Content-Type': 'application/json',
              'User-Agent': 'x402-probe/0.1',
              'X-Payment': 'x402_fake1234567890abcdef',
            },
            body: JSON.stringify({ endpoints: ['/probe'] }),
          });
          report.bypass_probe = {
            status: bRes.status,
            rejects_fake_prefix: bRes.status === 402,
          };
        } catch (err) {
          report.paid_probe = { status: 0, error: String(err.message || err) };
        }
      }

      return {
        content: [{ type: 'text', text: JSON.stringify(report, null, 2) }],
        details: report,
      };
    },
  });
}
