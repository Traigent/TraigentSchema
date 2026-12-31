- **Seven project operations are declared at the address where they are served.** Projects list
  and read, project memberships list, create and change, production requirement create and the TVL
  import move from `/api/v1/projects...` to `/api/v1beta/projects...`. Requests, answers and
  operation ids do not change. The second declarations of project create and update,
  core-metrics overview and experiment trend under `/api/v1` are removed.
