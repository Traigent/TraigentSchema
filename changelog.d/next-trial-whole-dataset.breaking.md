- **A next-trial suggestion says "whole dataset" in one word.** `session_next_trial_response_schema.json`
  describes the typed suggestion's `dataset_subset`: `selection_strategy: "full_dataset"` with an empty
  `indices` means every row; any other strategy, or none, needs a non-empty `indices` and means exactly
  those rows. Every other combination is invalid, including a full list marked `full_dataset`.
  `confidence_level` and `estimated_representativeness` are required.
