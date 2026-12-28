- **`datasets/session_evaluation_examples_schema.json`.** The closed, optional
  `evaluation_examples` block of a typed session create: `row_count` and `rows` of `row`, `input`
  and `expected_output`. It is customer content and is allowed only with an explicit declared
  `dataset_id`.
- **`evaluation_examples_stored` in the session create answer.** The number of examples stored
  with the run; present only when the request carried `evaluation_examples` and they were stored.
