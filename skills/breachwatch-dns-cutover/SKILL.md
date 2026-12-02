---
name: breachwatch-dns-cutover
description: Verify an operator-owned DNS cutover with BreachWatch and compare before and after DMARC reports when available. Use for exact-zone changes to mail routing, DNS records, or DNS provider migration.
---

# Verify a DNS cutover

1. Connect the BreachWatch MCP server at `https://identity-breach-response.org/mcp` with the caller’s product key. Request the exact zone apex and an authorized change plan. Each call uses the same key.
2. Call `bw_cutover_verify` with `{"zone":"example.com"}` to get an expiring TXT challenge. Publish the exact record and value using the caller’s authorized DNS provider. Preserve unrelated TXT values. The proof applies to the exact apex. Use a separate challenge for a delegated zone.
3. Call `bw_cutover_verify` with the zone and 3–5 record expectations. For example, against a controlled fixture:

   ```json
   {
     "zone": "example.com",
     "rules": [
       {"name":"example.com","type":"A","expected":"192.0.2.10"},
       {"name":"example.com","type":"MX","expected":{"priority":10,"exchange":"mail.example.com."}},
       {"name":"_dmarc.example.com","type":"TXT","expected":"v=DMARC1; p=reject"}
     ]
   }
   ```

   Use explicit `null` when the expected outcome is no records of that type. Inspect `authorization.status`, and report authoritative and recursive views per rule. If proof is required, check the exact TXT and expiry. If observation is unknown or recursive caches disagree, retain the receipt and repeat after the observed TTL or resolver recovery. Store the complete response data if you will pass it back as `previous_receipt` with the same plan. Comparisons label prior evidence as caller-supplied.
4. For mail cutovers, call `bw_dmarc_cutover` with the verified `zone`, the change time in UTC seconds as `cutover_utc`, and the same receiver’s before and after aggregate reports as `before_xml` and `after_xml`. Keep raw XML and the product key out of shared artifacts. Keep the report’s typed reasons when it is `inconclusive`. Each report needs at least 100 in-scope messages in comparable windows. A comparable result supplies message-weighted alignment changes.
5. Save the verified result and the last observation timestamp for resumption. Once the verification workflow is finished and authorized to change DNS, remove only the temporary TXT value created for this proof.

Dry-run expectation with the controlled DNS fixture: an absent TXT returns `required`, the exact caller-bound TXT verifies, and a different caller’s key cannot reuse it. With 100 matching DMARC messages on each side the fixture is `comparable`; with a missing report it is `inconclusive`.
