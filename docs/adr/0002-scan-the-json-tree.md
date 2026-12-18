# 0002: Scan every string of an ordered JSON tree

**Context.** Decoding requests into structs would only scan the fields we know. Data can also sit in tool arguments, tool descriptions, metadata or fields added to the API later. JSON parsers also disagree on duplicate keys, so a gateway and an upstream can read the same bytes differently.

**Decision.** Parse into a tree that keeps key order and number literals. Scan every string, including unknown object keys. Forward the re-encoded tree, never the original bytes. Reject duplicate keys, trailing data and nesting deeper than 100.

Not scanned: base64 image, audio and file data, `logprobs`, and known enum values such as `"role": "user"`. Generated identifiers (`id`, `tool_call_id`) skip only the entropy check.

Key order is kept because OpenAI structured outputs follow the order of the schema.

**Consequences.** Locations in logs contain only known field names; unknown ones become `*`, because they are caller-controlled text. `logprobs` are removed whenever text is redacted, and always in enforced streams, since they repeat the content token by token.
