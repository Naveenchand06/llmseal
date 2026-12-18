# 0007: In-memory limits with token reservations

**Decision.** A token bucket per tenant for requests, and a daily token budget that resets at 00:00 UTC. A request reserves its estimated prompt tokens (4 bytes per token) before scanning, and the reservation is replaced by the real usage afterwards. Parallel requests therefore see each other.

If the upstream reports no usage, which is common for streams, the completion is estimated the same way and the audit event is marked `tokens_estimated`. llmseal does not add `stream_options.include_usage`, because that changes what the client receives.

**Consequences.** Output length is unknown in advance, so running requests can overshoot the budget. Counters are lost on restart and are per process: two replicas mean twice the limit.
