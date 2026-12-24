-- Inserts test rows into the four tables the dashboard reads.
--
-- Run by support/database.ts with psql. The rows arrive on standard input as
-- one JSON document, {"threat_detections": [...], "ioc_matches": [...],
-- "fim_events": [...], "security_events": [...]}, and are turned into rows by
-- json_populate_recordset. No value is ever part of this SQL text, so a row
-- can hold any characters a column accepts. A value that does not fit its
-- column stops the script: nothing is cut to size here.
--
-- Prints one line per table: the table name and the number of rows inserted.

\set ON_ERROR_STOP on

BEGIN;

CREATE TEMPORARY TABLE dashboard_seed (doc json NOT NULL) ON COMMIT DROP;

\copy dashboard_seed (doc) FROM pstdin

WITH inserted AS (
    INSERT INTO threat_detections
        (device_id, timestamp_ms, machine_ip, category, sub_type, severity,
         confidence, mitre_id, mitre_name, mitre_tactic, description, evidence,
         received_at)
    SELECT r.device_id, r.timestamp_ms, r.machine_ip, r.category, r.sub_type, r.severity,
           r.confidence, r.mitre_id, r.mitre_name, r.mitre_tactic, r.description, r.evidence,
           r.received_at
    FROM dashboard_seed s,
         json_populate_recordset(NULL::threat_detections, s.doc -> 'threat_detections') AS r
    RETURNING 1
)
SELECT 'threat_detections', count(*) FROM inserted;

WITH inserted AS (
    INSERT INTO ioc_matches
        (device_id, timestamp_ms, machine_ip, ioc_type, ioc_value, severity,
         feed_source, matched_in, mitre_id, description, tags, received_at)
    SELECT r.device_id, r.timestamp_ms, r.machine_ip, r.ioc_type, r.ioc_value, r.severity,
           r.feed_source, r.matched_in, r.mitre_id, r.description, r.tags, r.received_at
    FROM dashboard_seed s,
         json_populate_recordset(NULL::ioc_matches, s.doc -> 'ioc_matches') AS r
    RETURNING 1
)
SELECT 'ioc_matches', count(*) FROM inserted;

WITH inserted AS (
    INSERT INTO fim_events
        (device_id, timestamp_ms, machine_ip, change_type, file_path, old_hash,
         new_hash, old_size, new_size, severity, mitre_id, description, received_at)
    SELECT r.device_id, r.timestamp_ms, r.machine_ip, r.change_type, r.file_path, r.old_hash,
           r.new_hash, r.old_size, r.new_size, r.severity, r.mitre_id, r.description, r.received_at
    FROM dashboard_seed s,
         json_populate_recordset(NULL::fim_events, s.doc -> 'fim_events') AS r
    RETURNING 1
)
SELECT 'fim_events', count(*) FROM inserted;

WITH inserted AS (
    INSERT INTO security_events
        (device_id, timestamp_ms, machine_ip, rule_name, severity, category,
         matched_text, received_at)
    SELECT r.device_id, r.timestamp_ms, r.machine_ip, r.rule_name, r.severity, r.category,
           r.matched_text, r.received_at
    FROM dashboard_seed s,
         json_populate_recordset(NULL::security_events, s.doc -> 'security_events') AS r
    RETURNING 1
)
SELECT 'security_events', count(*) FROM inserted;

COMMIT;
