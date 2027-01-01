- **Contracts for served operations that had none.** Billing usage summary and admission preflight,
  identity confirmation, device code lookup and invitation acceptance are declared with their
  request, response and error bodies.
- **The compliance attestation capabilities read is declared again.** It was dropped from the
  contract although the service serves it.
- **Preflight `reservation_preview` may carry `benchmarks`**, which the service returns for
  benchmark actions.
- **Preflight request corrected.** `agent_create` is removed from `action` (the service
  refuses it), `requested` may be null, and requested units stop at the largest double-precision
  number.
- **A request without usable credentials may answer `{error, message}`** (none sent, an unknown API
  key, a disabled account) on the billing and authentication operations above; their 401 declares that
  body beside the error envelope.
- **503 is declared where an account check can fail closed** (billing usage summary and preflight,
  device code lookup, compliance capabilities).
- **Billing operations say which API keys they accept**: only keys with project-wide access.
- **Enrolment-only sign-in tokens** are refused with `{error, message, mfa_setup_required}`, declared on
  the billing and authentication operations above.
- **Tighter answers where the service always sends more**: quota blockers name their resource and
  quantities, usage rows are never empty, confirmation refusals carry their code (except for
  enrolment-only tokens and requests without usable credentials), and capabilities 500 and 503 carry `internal_error`.
