- **Create-example-from-trace moves under the project.** The operation is
  declared at
  `/api/v1/projects/{project_id}/evaluation-datasets/{evaluation_dataset_id}/examples/from-trace`
  with `project_id` and `evaluation_dataset_id` path parameters and the
  operation id `project_trace_datasets.create_evaluation_dataset_example_from_trace`.
  The former `/api/v1beta/evaluation-datasets/{evaluation_dataset_id}/examples/from-trace`
  path is removed with no alias (replacement: the project path above), and so
  is the project-level `/api/v1beta/projects/{project_id}/evaluation-datasets/{evaluation_dataset_id}/examples/from-trace`
  mount (replacement: the same `/api/v1/projects/...` path).
  **Response shape change (breaking):** the 201 response is the success
  envelope `{success, message, data}`; the created example, including
  `data.source_trace_id`, is under `data`. The request body is unchanged.
