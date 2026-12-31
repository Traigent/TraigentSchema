- **`external_generation_allowed` on datasets.** The dataset resource and the dataset create and
  update requests declare the optional field (boolean or null). A dataset update now requires at
  least one property instead of `name`, `type` and `label`. A validator built from an earlier
  version rejects a dataset response that carries the field, because the resource object is closed.
