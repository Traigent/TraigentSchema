- **Compare two configuration runs on the same rows.**
  `GET /api/v1/projects/{project_id}/experiment-runs/{experiment_run_ref}/example-comparison`
  returns, for one metric and direction, how many dataset rows both runs measured, their means
  over those rows, and which single rows, when removed, change the leader
  (`experiment_run_example_comparison_response_schema.json`). It makes no statistical claim.
