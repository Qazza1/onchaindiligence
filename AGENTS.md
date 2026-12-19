# Agent instructions — OnChainDiligence core API and Agent Evidence

This is a public repository. Read README.md, docs/PRODUCT_DIRECTION.md, docs/PUBLIC_ACTION_RECEIPT_V1.md, docs/AGENT_EVIDENCE_INTEROP.md, docs/OFAC_SDN_SCREENING.md and relevant implementation/spec files for the assigned scope. Do not publish confidential project or operational data. Maintainers may supply additional approved task context separately.

## Working rules

- Read the assigned task, current repository files and actual branch/head before changing anything. Preserve unrelated work. Use an isolated branch/worktree, focused changes, existing dependency lockfiles and test scripts; never run a live paid canary, submit a transaction, deploy, change production settings, or perform migrations without explicit authorization.
- Preserve payment intent, external authorization, provider assertions, independently observed settlement and receipt integrity as distinct concepts. Never infer authorization, delivery, safety or compliance from a signature or transfer alone. Preserve uncertainty, exact network/asset/atomic amounts, stable operation identity and safe recovery. Never create new payment identity on an ambiguous outcome.
- Keep secrets and customer/tenant data out of source, logs, fixtures, screenshots and PRs. Use synthetic fixtures. Treat stale/unavailable providers as unknown/error rather than successful empty results.
- Report exact changed behavior, branch/commit, PR, scoped tests and limitations. Merged code is not proof of live deployment or feature enablement. Record material status in the task-linked PR/issue; maintainers coordinate project-level status separately. Do not publish private operational context.

## API and evidence-specific
- Preserve receipt and evidence schema compatibility, canonicalization, signature verification, trust policy and issuer binding. Make actual source claims and limits explicit; don't conflate attestation integrity with objective truth. Preserve frozen Action Receipt v1 absent an explicitly reviewed compatible change.
- Keep OFAC screening scoped to validated current SDN evidence; preserve freshness, provenance, quarantine and fail-closed behavior. Non-match is not a universal clearance. Never bypass freshness to restore health.
- Check actual package.json scripts: npm run typecheck, npm test, and p1.9 workspace scripts for Agent Evidence. Inspect test(s) for external effects; run narrow offline fixtures when possible. Never invoke tools/canary or publish packages absent scope. Cross-language changes should maintain TS/Python interoperability. Keep code and docs aligned; no future project decisions inferred from examples.
