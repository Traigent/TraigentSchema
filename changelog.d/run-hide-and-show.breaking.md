- **Hiding and showing runs and experiments.** The run list, the experiment list and the two
  group lists take `include_hidden`, report `hidden_count` and leave hidden items out by
  default. The run and experiment updates accept a body of `hidden` alone; hiding what has not
  finished is refused with `RUN_NOT_FINISHED`. Runs and experiments answer `hidden` and
  `hidden_at`; runs and trials `content_state`, which a client handles as `present` or
  `erased`. Runs of a dataset answer `hidden`. The answers gain these fields, so a client that
  rejects unknown fields must take the new contract.
