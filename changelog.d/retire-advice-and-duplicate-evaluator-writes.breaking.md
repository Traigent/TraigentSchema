- **Ten operation declarations are removed; no alias is kept.** Under
  `/api/v1/projects/{project_id}`:
  `GET /example-scoring/{experiment_run_id}/curation-advice`,
  `POST /analytics/experiments/{experiment_run_id}/fit-irt`,
  `GET /analytics/experiments/{experiment_run_id}/next-steps` and
  `POST /analytics/experiments/{experiment_run_id}/next-steps/{decision_id}/receipt`.
  Under `/api/v1beta/projects/{project_id}`, superseded by the same operations
  under `/api/v1/projects/{project_id}`: `POST /evaluators`,
  `GET` and `PATCH /evaluators/{evaluator_id}`,
  `POST /evaluators/{evaluator_id}/execute`,
  `POST /evaluators/{evaluator_id}/backfill` and `POST /scores`.
  Removed with them: the `next_steps_receipt_response_schema.json`,
  `next_steps_receipt_request_schema.json`, `irt_fit_accepted_response_schema.json`,
  `feature_disabled_response_schema.json`, `db_integrity_error_schema.json` and
  `idempotency_middleware_error_schema.json` schemas, which no operation uses.
