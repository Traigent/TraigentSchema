- Content classes `customer_content` and `customer_identifier` for customer-authored text and
  customer-chosen ids. The experiment group contract tags every customer-text field with them (and
  bounds each tagged field with `maxLength` 255 or `maxProperties`), and the content-class lint now
  audits that document by default-deny: an untagged free-text field fails the check.
