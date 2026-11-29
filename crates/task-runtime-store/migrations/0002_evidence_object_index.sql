-- The evidence rows about one object are found through this index, which holds the object kind,
-- the first key part, and `seq`. A stored entry that is not JSON gets `NULL` for both
-- expressions, so the index builds over a database that holds a damaged row, and the chain check
-- still reports that row. The expressions match the ones that the lookups in `evidence.rs` use.
CREATE INDEX evidence_object ON evidence (
    (CASE WHEN json_valid(CAST(entry AS TEXT)) THEN
        json_extract(CAST(entry AS TEXT), '$.object.kind') END),
    (CASE WHEN json_valid(CAST(entry AS TEXT)) THEN
        json_extract(CAST(entry AS TEXT), '$.object.key[0]') END),
    seq
);

-- The records of one task are listed and counted through these indexes, so the cost of an export
-- depends on the task and not on the size of the database.
CREATE INDEX approvals_by_task ON approvals (task_id, seq);
CREATE INDEX grants_by_task ON grants (task_id, seq);
CREATE INDEX placements_by_task ON placements (task_id, seq);
