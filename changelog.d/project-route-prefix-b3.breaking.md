- **Six `/api/v1beta` project mounts are retired in favour of `/api/v1/projects/{project_id}/...`.**
  None of them was declared in this repository before; each is listed with its replacement. The replacements are served; the create, revise and retire operations are not declared in this release.
  - `POST /api/v1beta/projects/{project_id}/production-requirements` is replaced by
    `POST /api/v1/projects/{project_id}/production-requirements`
  - `POST /api/v1beta/projects/{project_id}/production-requirements/tvl-import` is replaced by
    `POST /api/v1/projects/{project_id}/production-requirements/tvl-import`
    (`importTvlReactiveContract`, unchanged).
  - `POST /api/v1beta/projects/{project_id}/production-requirements/{head_id}/revisions` is replaced by
    `POST /api/v1/projects/{project_id}/production-requirements/{head_id}/revisions`
  - `POST /api/v1beta/projects/{project_id}/production-requirements/{head_id}/retire` is replaced by
    `POST /api/v1/projects/{project_id}/production-requirements/{head_id}/retire`
  - The export declaration `GET /api/v1/projects/{project_id}/experiments/{experiment_ref}/export`
    is removed and re-declared at the `{experiment_id}` template below.
  - `GET /api/v1beta/projects/{project_id}/experiments/{experiment_id}/export` is replaced by
    `GET /api/v1/projects/{project_id}/experiments/{experiment_id}/export`
    (`experiment.export_experiment`). The root `GET /api/v1/experiments/{experiment_id}/export`
    is still served. The path parameter is the stored experiment id, not a minted
    experiment reference.
  - `POST /api/v1beta/projects/{project_id}/evaluation-datasets/{evaluation_dataset_id}/examples/from-trace`
    is replaced by the `/api/v1/projects/...` path of the same name (see the create-example-from-trace entry).
