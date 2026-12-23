- **Creating and updating projects under `/api/v1beta/projects`** is declared as
  served, with the success envelopes and refusals.
- **Project experiment list and core metrics.** The experiment list, the core
  metrics overview and the experiment trend under
  `/api/v1beta/projects/{project_id}` are declared as served.
- **Production requirement list.** The list under
  `/api/v1beta/projects/{project_id}/production-requirements` is declared.
- **Configuration run writes.** The status, measurement and summary-stats writes
  are declared, each answering the run record without an envelope.
