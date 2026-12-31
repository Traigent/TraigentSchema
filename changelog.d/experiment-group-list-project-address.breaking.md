- **The experiment group list has a project address.**
  `GET /api/v1/projects/{project_id}/experiment-groups` is declared with the
  filters `agent_id`, `dataset_id`, `dataset_scope`, `search`, `sort_by` and
  `sort_order`, and takes either page numbers (`page`, `per_page`, with a total)
  or a cursor (`limit` up to 200, `cursor`). It is marked
  `x-asserted-against-backend: false` until it is served there.
- **`POST /api/v1/projects/{project_id}/experiment-groups/search` is withdrawn,**
  with the `ExperimentGroupSearchRequest` and `ExperimentGroupsPageEnvelope`
  definitions that only it used. The error code `group.not_found` is not used by
  the list.
