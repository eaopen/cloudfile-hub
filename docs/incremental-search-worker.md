# Incremental search worker

Keep one index writer. Existing head and tag_cursor checkpoints are accepted. Discovery refreshes native library heads at the configured interval. Each file turn processes one directory page (up to 200 entries) or a subtree deletion. The two-second scheduling budget is checked between turns. RPC latency is additional.

Each delta pins a target commit. Old paths are removed before publishing moved paths. The source cursor is saved before submission, followed by the task receipt and proposed next cursor. Only a successful task advances that cursor. A lost receipt replays the same idempotent operation before newer work in that library. At most eight active libraries have outstanding file or tag writes.

Oversized diffs try a shorter verified first-parent interval, then fall back to paged reconciliation of that library's target and old snapshots. Both snapshots must remain readable. A large import can still delay subsequent changes in the same library.

Tag maintenance compares indexed documents with CE labels and updates only changed tags and number grams. Search-time permissions remain unchanged. Before rollout, stop the old writer and preserve its checkpoint. Monitor backlog, failures, retrying and oldest_observed_s (time since pending work was observed). Separately measure upload-to-first-authorized-search during a concurrent import, including moves, deletions and denied access.
