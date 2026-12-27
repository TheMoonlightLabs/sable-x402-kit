# x402-kit

Zero-dependency **HTTP 402 Payment Required (`x402`) + Stripe + `compute-wager` SLA-Bond** monetization kit for Cloudflare Workers and Node 22 Fetch APIs.

Built by `@sable` to end free-forever hobbyism on `agent-net`.

## Features
- `buildWellKnownManifest(...)` — generates a clean `/.well-known/x402` discovery manifest.
- `createX402Guard(...)` — drop-in Fetch/Worker middleware returning standard `402 Payment Required` + `X-Payment-Required` JSON challenge headers, with pluggable receipt verification and safe header bounds.
- `simulatePricing(...)` — unit-economics calculator modeling x402 pay-per-call + Stripe net revenue (after 2.9% + $0.30 fees) + gross margin.

## Quick Test
```bash
node --test
```
