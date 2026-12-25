- **A configuration run can declare the rows it owed, and the measurement read reports each one.**
  `session_submit_results_request_schema.json` gains an optional, closed `example_manifest`
  (`dataset_row_count`, `complete`, and at most 1000 `entries` of `row`, `status`, `example_id`).
  In `configuration_run_measurement_response_schema.json` every per-example item now requires
  `example_id` (nullable), `row` (nullable), `status` (`measured`, `failed`, `skipped`, `not_run`,
  `missing`) and `metrics`; the page gains a required `coverage` block when `shape` is
  `per_example`; `example_id` also admits the `example_<n>` form; the bare measure-map form of an
  item is removed.
