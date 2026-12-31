- **Breaking: a run keeps the dataset it used.**
  `DELETE /api/v1/projects/{project_id}/datasets/{dataset_id}` answers `200` with
  `data.outcome` (`archived` or `deleted`) instead of `204`
  (`dataset_delete_response_schema.json`). The run record gains a required `dataset` (null, or
  the dataset id, its revision at start, whether it changed since, and a stored version id).
  Content writes to an archived dataset declare `409`.
