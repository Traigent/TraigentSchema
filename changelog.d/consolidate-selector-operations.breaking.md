- **Per-field and per-view operations consolidated into project-scoped selector
  declarations.** The API key update (PUT) and suspend (POST) declarations are
  replaced by `PATCH /api/v1/keys/{key_id}`; the audit health, statistics and
  retention-policies reads are declared at `/api/v1/audit/health`,
  `/statistics` and `/retention-policies`; the four
  per-field configuration run writes by `PATCH` on the configuration run; the
  project export, rate-limit and retention policy reads and updates by `GET` and
  `PATCH /api/v1/projects/{project_id}/policies?policy=`; dataset update and
  dataset example update move from `PUT` to `PATCH`; and dataset
  generate-examples moves to `POST /api/v1/projects/{project_id}/dataset-generations`
  with `dataset_id` in the body. Also declared: `GET /api/v1/me`,
  `GET /api/v1/keys/{key_id}/resources` and `/usage`,
  `GET /api/v1/projects/{project_id}/configuration-runs?experiment_run_id=` and
  `GET /api/v1/projects/{project_id}/experiment-runs/{run_id}?view=`.
