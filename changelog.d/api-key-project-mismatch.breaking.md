- **New refusal `API_KEY_PROJECT_MISMATCH` (403).** A project-bound API key that asks for another project is
  answered with this code and one fixed message. It is added to the project context error codes and the process
  record refusals, and its former message is removed from the `PROJECT_ACCESS_DENIED` body.
