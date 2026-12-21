- **API-key operations share one address family, `/api/v1/keys`.** No alias is
  kept; operation ids and request bodies are unchanged:
  `GET /api/v1/api-keys/{key_id}` is now `GET /api/v1/keys/{key_id}/resources`,
  `PATCH /api/v1/api-keys/{key_id}` is now `PATCH /api/v1/keys/{key_id}`, and
  `GET /api/v1/api-keys/{key_id}/usage` is now
  `GET /api/v1/keys/{key_id}/usage`. `GET /api/v1/keys/{key_id}` still returns
  the key itself.
  `PATCH /api/v1/keys/{key_id}` has one response: an update and a suspension both
  return the key record.
