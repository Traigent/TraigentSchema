- **Agent deletion refusals no longer declare an archive address.**
  `agent_conflict_error_schema.json` drops `can_archive` and
  `archive_url_template`: the archive address it named is not served, and the
  service sends neither field. The error codes of the refusals are listed in
  the description.
- **Descriptions name served addresses.** Request and response schema
  descriptions, the analytics catalogue description and the reactive layer
  entry of the contract root that still named removed addresses now name the
  served ones. No shape changes.
