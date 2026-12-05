- **Measure operations and core metrics overview move to project-scoped paths (pre-release, acknowledged).** The operations are removed at their old addresses and declared at the project-scoped paths of the same tails. No alias is kept. Retired addresses, with the methods removed at each:
  - `/api/v1/measures`: GET, HEAD, POST
  - `/api/v1/measures/default`: POST
  - `/api/v1/measures/{measure_id}`: GET, HEAD, PUT, DELETE
  - `/api/v1beta/projects/{project_id}/measures`: GET, HEAD, POST
  - `/api/v1beta/projects/{project_id}/measures/default`: POST
  - `/api/v1beta/projects/{project_id}/measures/{measure_id}`: GET, HEAD, PUT, DELETE
  - `/api/v1beta/projects/{project_id}/core-metrics/overview`: GET, HEAD
  - `/api/v1beta/core-metrics/overview`: GET, HEAD

  Preflight (OPTIONS) requests to the retired addresses also return 404. Request bodies are unchanged.
