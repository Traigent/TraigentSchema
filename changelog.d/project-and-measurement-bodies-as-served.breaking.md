- **Project request bodies match the service.** Create requires `name` only and
  takes no `status`; `slug` is at most 63 characters; `name` must start with a
  letter or digit and holds letters, digits, spaces, `.`, `-` and `_`;
  `description` is at most 4000 characters. Update accepts an empty object and
  null fields, which leave the value unchanged.
- **Measurement updates.** `measures` may also be an object with a `metrics`
  map; an empty value is refused, and a list holds at most 1000 results.
