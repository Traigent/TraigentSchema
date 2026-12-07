- Five read operations are now declared at their project path, with the served parameters, statuses and response bodies:
  - GET /api/v1/projects/{project_id}/experiment-runs/runs/{run_id}/configurations (project_experiment_runs.get_configuration_runs)
  - GET /api/v1/projects/{project_id}/experiment-runs/runs/{run_id}/report-payload (project_experiment_runs_report.get_optimization_report_payload)
  - GET /api/v1/projects/{project_id}/features/report-module-status (project_experiment_runs_report.get_report_module_status)
  - GET /api/v1/projects/{project_id}/traces/{trace_id} (trace.get_trace), replacing GET /api/v1/traces/{trace_id}
  - GET /api/v1/projects/{project_id}/traces/graphs/{graph_id} (trace.get_graph), replacing GET /api/v1/traces/graphs/{graph_id}
  The two root trace reads are removed with no alias. The root report-payload and report-module-status declarations remain.
