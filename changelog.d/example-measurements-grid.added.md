- **Compare chosen configuration runs row by row.**
  `GET /api/v1/projects/{project_id}/experiment-runs/{experiment_run_ref}/example-measurements`
  returns, per dataset row, what each of up to 10 configuration runs of one experiment run got
  (`experiment_run_example_measurements_response_schema.json`). Rows are lined up only between
  columns that declared an `example_manifest` with the same dataset row count.
