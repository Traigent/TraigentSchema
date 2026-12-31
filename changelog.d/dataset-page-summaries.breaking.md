- **The dataset list and the single dataset read answer a `summary`** (`waiting_count`,
  `missing_answer_count`, `last_run`), with their own response schemas. The list declares its
  paging, sorting and `needs_attention` query parameters.
- **A dataset's experiment runs** also answer `name`, `configuration_count`, `example_results` and
  `changed_examples`, all required.
