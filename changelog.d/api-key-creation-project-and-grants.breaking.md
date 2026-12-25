- **Create-key answer.** The data of the create-key answer now requires `project_id` (the project the key
  belongs to, or null).
- **Create-key request.** New optional `resource_access_scope`: send `granted` for a resource type to create
  the key without automatic access to records of that type.
