- **Find the rows no configuration solved, and record why.**
  `GET /api/v1/projects/{project_id}/experiment-runs/{experiment_run_ref}/unsolved-examples`
  lists, for one metric, direction and pass mark, the dataset rows no comparable configuration
  solved (`experiment_run_unsolved_examples_response_schema.json`). `PUT` and `DELETE` on
  `.../unsolved-examples/{row}/diagnosis` record one cause from a closed list: an API key may
  suggest it, only a signed-in person confirms or removes it.
