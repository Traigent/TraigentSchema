- **The hybrid session operations leave the contract.** `POST /api/v1/hybrid/sessions` and the
  status, results and abort operations under it are removed, with
  `hybrid_session_create_request_schema.json` and `hybrid_session_schema.json`. Session optimization
  is declared under `/api/v1/sessions`.
