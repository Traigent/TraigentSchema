- **Verification of a supplied process record leaves the contract.**
  `POST /api/v1/projects/{project_id}/process-records/verify` is removed, with its request and
  answer schemas. The package's `verify_process_record_certificate` function is unchanged.
