- **The run comparison no longer flags "suspicious examples".** `suspicious_examples` is removed
  from `results/comparison_response_schema.json`: it compared scores with a fixed threshold and
  ignored whether higher or lower was better. Nothing replaces it in the comparison.
