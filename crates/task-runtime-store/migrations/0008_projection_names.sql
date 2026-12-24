-- Only change the wire fields of queued events. Keep opaque summaries intact.
UPDATE coordinator_projection_outbox
SET event_json = CAST(json_set(CAST(event_json AS TEXT), '$.event_type',
    CASE json_extract(CAST(event_json AS TEXT), '$.event_type')
        WHEN 'action.uncertain' THEN 'action_uncertain'
        WHEN 'action.completed' THEN 'action_dispatched'
    END) AS BLOB)
WHERE CASE WHEN json_valid(CAST(event_json AS TEXT)) THEN
    json_extract(CAST(event_json AS TEXT), '$.event_type') IN ('action.uncertain','action.completed') END;

UPDATE coordinator_projection_outbox
SET event_json = CAST(json_set(CAST(event_json AS TEXT), '$.reconciliation_state', 'ReconcileNeeded') AS BLOB),
    freeze = 1
WHERE CASE WHEN json_valid(CAST(event_json AS TEXT)) THEN
    json_extract(CAST(event_json AS TEXT), '$.reconciliation_state') = 'reconcile_needed' END;
