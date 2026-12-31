- **Restore declarations of operations that remain served.** Sixteen
  operations were dropped from the contract by the superseded-operations
  removal although the service still serves them: the seven smart-ops v2
  decision, lifecycle and shadow-evaluation operations, the fleet-observe
  cluster read, the observability trace and observation score summaries, the
  SOC 2 compliance report, the billing spend policy, usage check and wallet
  ledger reads, the configuration-run cancel, and the project dataset file
  upload. Each is restored exactly as previously declared; no other operation
  changes.
  The restored smart-ops operations now declare the standard rate-limit
  (429) response.
