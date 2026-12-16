- **Five project experiment write operations move from `/api/v1beta/projects/{project_id}/...` to `/api/v1/projects/{project_id}/...`.**
  The tail, method and operationId are unchanged; the old paths are removed with no alias.
  - `POST /api/v1/projects/{project_id}/experiments` (`project_experiments.create_experiment`)
  - `PUT /api/v1/projects/{project_id}/experiments/{experiment_id}` (`project_experiments.update_experiment`)
  - `PATCH /api/v1/projects/{project_id}/experiments/{experiment_id}` (`project_experiments.rename_experiment`)
  - `DELETE /api/v1/projects/{project_id}/experiments/{experiment_id}` (`project_experiments.delete_experiment`)
  - `POST /api/v1/projects/{project_id}/experiments/bulk-update-status` (`project_experiments.bulk_update_experiment_status`)
