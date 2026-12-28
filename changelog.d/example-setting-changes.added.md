- **See which settings one example's result was seen to change with.**
  `GET /api/v1/projects/{project_id}/experiment-runs/{experiment_run_ref}/example-setting-changes`
  counts, for one dataset row, metric, direction and pass mark, the configurations that solved
  it and, per setting, the pairs of configurations differing only in that setting that landed on
  opposite sides of the mark
  (`experiment_run_example_setting_changes_response_schema.json`). The counts are about the
  settings the runs recorded: a setting nobody recorded cannot be seen, and a count is not a cause. `content`
  says whether the row's results were measured on the same example; when `unknown`, the counts may
  compare different examples stored under the same row number.
