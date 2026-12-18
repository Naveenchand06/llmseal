# 0003: Sliding window for streams

**Context.** A secret can be split across many stream chunks. Buffering the whole answer would defeat streaming.

**Decision.** For each text channel (choice and field, or tool call), hold back the last `stream_window` characters (default 256):

1. The release point is `length - window`, moved back so it never splits a run of non-space characters. Keys, JWTs and connection strings are single runs, so they are never cut, whatever their length.
2. If a finding crosses the release point, the point moves in front of it until the finding is complete.
3. A channel holds at most about 16 KB. A finding larger than that terminates the stream. A run without a finding is released, because it is a file and not a key.
4. The last 64 released characters are kept as context, so `api_key=` still counts for the token that follows.

On a block the held text is dropped and the client gets an error event followed by `[DONE]`.

In monitor mode chunks are forwarded at once and only copies are scanned, so shadow mode adds no delay.

**Consequences.** The first text appears after about 256 characters. Text released before a later finding cannot be recalled. A regex deny rule that matches text longer than the window, with spaces in it, can be missed in a stream.
