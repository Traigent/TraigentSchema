- **Breaking: dataset result reads say more.** The example comparison replaces
  `lead_holds_without_any_one` with `rows_that_change_leader` (null, or the rows whose removal
  changes the leader). Every row of the example measurements read gains a required
  `verdict`; the read also takes `metric`, `direction` and `pass_mark`, together, to judge and
  order its rows.
