- **Production requirement create, revise and retire are declared.**
  `POST /api/v1/projects/{project_id}/production-requirements` (create),
  `POST .../production-requirements/{head_id}/revisions` (revise) and
  `POST .../production-requirements/{head_id}/retire` (retire) are new public
  operations (`project_production_requirements.create_project_requirement`,
  `.revise_project_requirement`, `.retire_project_requirement`), in
  `production_requirements/production_requirement_write_endpoints.json`. Each
  requires the project role editor and agent write access, answers 201 with the
  requirement revision, and uses closed error bodies.
