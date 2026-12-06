- Content classes `customer_content` and `customer_identifier` for customer-authored text and
  customer-chosen ids. The experiment group contract tags every customer-text field with them
  (bounded by `maxLength`, `maxItems` or `maxProperties`, except the few response fields whose
  producing contract states no bound), and the content-class lint now audits that document by
  default-deny: an untagged free string (any format other than date-time, date or uuid), or an
  object that is not closed with `additionalProperties: false`, fails the check.
