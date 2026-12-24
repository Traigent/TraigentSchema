- **Run snapshot links.** `POST` and `GET /api/v1/projects/{project_id}/experiment-runs/{experiment_run_ref}/snapshot-links`
  (`experiment_run.record_run_snapshot_link`, `experiment_run.get_run_snapshot_links`): an append-only record of which
  snapshot IDs belong to a run, one link per phase (`start`, `end`), with a closed completeness status and reason codes.
  Bodies name runs by `experiment_run_ref` (`parent_run_ref` for a restored run); the path also accepts the run id.
  The snapshots stay with the client; links are client-declared, not proof of what ran. New schemas
  `execution/run_snapshot_link_schema.json` and `execution/run_snapshot_link_problem_schema.json`. Additive.
