- **`operationId` and path parameters on six project evaluator and score
  operations** under `/api/v1/projects/{project_id}`: `POST /evaluators`,
  `GET` and `PATCH /evaluators/{evaluator_id}`,
  `POST /evaluators/{evaluator_id}/execute`,
  `POST /evaluators/{evaluator_id}/backfill` and `POST /scores`. The ids
  (`project_evaluation.*`) and the `project_id` and `evaluator_id` parameter
  declarations are those of the removed `/api/v1beta` declarations.
