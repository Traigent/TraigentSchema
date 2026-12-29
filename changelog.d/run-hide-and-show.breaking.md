- **Hiding and showing runs and experiments.** The run list, the experiment list and the two
  group lists take `include_hidden` and report `hidden_count`, and leave hidden items out by
  default. The run and experiment updates accept a body of `hidden` alone; hiding one that is
  still going is refused with `RUN_NOT_FINISHED`. Runs and experiments state `hidden` and
  `hidden_at`; runs and trials state `content_state`, and runs and grouped trials
  `content_erased_at`. The answers gain these fields, so a client that rejects unknown fields
  must take the new contract.
