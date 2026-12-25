// Test rows for the four tables the dashboard reads: their types, synthetic
// defaults, and the seeder that inserts them.
//
// Synthetic data only: addresses from the documentation ranges (192.0.2.0/24,
// 198.51.100.0/24, 203.0.113.0/24), host names under .lab.test and
// example.invalid.

import type { OwnDatabase } from './database';

/** threat_detections. The dashboard shows the columns marked "shown". */
export interface Threat {
  device_id: number; // shown
  timestamp_ms: number; // shown as a time of day
  machine_ip: string | null;
  category: string; // shown, VARCHAR(64) NOT NULL
  sub_type: string;
  severity: string; // shown, VARCHAR(16) NOT NULL
  confidence: number | null;
  mitre_id: string | null; // shown, VARCHAR(32)
  mitre_name: string | null;
  mitre_tactic: string | null;
  description: string | null; // shown, first 60 characters, VARCHAR(512)
  evidence: string | null;
}

/** ioc_matches. */
export interface IocMatch {
  device_id: number; // shown
  timestamp_ms: number; // shown as a time of day
  machine_ip: string | null;
  ioc_type: string; // shown, VARCHAR(32) NOT NULL
  ioc_value: string; // shown, first 40 characters, VARCHAR(256) NOT NULL
  severity: string; // shown, VARCHAR(16) NOT NULL
  feed_source: string | null; // shown, VARCHAR(128)
  matched_in: string | null;
  mitre_id: string | null;
  description: string | null;
  tags: string | null;
}

/** fim_events. */
export interface FimEvent {
  device_id: number; // shown
  timestamp_ms: number; // shown as a time of day
  machine_ip: string | null;
  change_type: string; // shown, VARCHAR(16) NOT NULL
  file_path: string; // shown, first 50 characters, VARCHAR(512) NOT NULL
  old_hash: string | null;
  new_hash: string | null;
  old_size: number | null;
  new_size: number | null;
  severity: string; // shown, VARCHAR(16) NOT NULL
  mitre_id: string | null; // shown, VARCHAR(32)
  description: string | null;
}

/** security_events. */
export interface SecurityEvent {
  device_id: number; // shown
  timestamp_ms: number; // shown as a time of day
  machine_ip: string | null;
  rule_name: string; // shown, VARCHAR(128) NOT NULL
  severity: string; // shown, VARCHAR(16) NOT NULL
  category: string | null;
  matched_text: string | null; // shown, first 50 characters, VARCHAR(512)
}

/**
 * How many characters each text column the dashboard shows can hold, apart
 * from severity and change_type (16 each).
 */
export const COLUMN_LENGTH = {
  threats: { category: 64, mitre_id: 32, description: 512 },
  iocs: { ioc_type: 32, ioc_value: 256, feed_source: 128 },
  fims: { file_path: 512, mitre_id: 32 },
  events: { rule_name: 128, matched_text: 512 },
} as const;

const threatDefaults: Threat = {
  device_id: 1101,
  timestamp_ms: 0,
  machine_ip: '192.0.2.11',
  category: 'port_scan',
  sub_type: 'tcp_syn_scan',
  severity: 'high',
  confidence: 0.9,
  mitre_id: 'T1046',
  mitre_name: 'Network Service Discovery',
  mitre_tactic: 'discovery',
  description: 'Port scan from 198.51.100.7 against host-a.lab.test',
  evidence: '42 refused connections in 10 s',
};

const iocDefaults: IocMatch = {
  device_id: 1202,
  timestamp_ms: 0,
  machine_ip: '192.0.2.12',
  ioc_type: 'domain',
  ioc_value: 'c2.example.invalid',
  severity: 'critical',
  feed_source: 'lab-feed',
  matched_in: 'dns_query',
  mitre_id: 'T1071',
  description: 'Lookup of a listed domain from host-b.lab.test',
  tags: 'lab,test',
};

const fimDefaults: FimEvent = {
  device_id: 1303,
  timestamp_ms: 0,
  machine_ip: '192.0.2.13',
  change_type: 'modified',
  file_path: '/etc/lab.test/app.conf',
  old_hash: 'a'.repeat(64),
  new_hash: 'b'.repeat(64),
  old_size: 120,
  new_size: 128,
  severity: 'medium',
  mitre_id: 'T1565.001',
  description: 'Configuration file changed on host-c.lab.test',
};

const eventDefaults: SecurityEvent = {
  device_id: 1404,
  timestamp_ms: 0,
  machine_ip: '192.0.2.14',
  rule_name: 'ssh_failed_password',
  severity: 'low',
  category: 'auth_failure',
  matched_text: 'Failed password for invalid user lab from 203.0.113.9 port 50022 ssh2',
};

/** Rows to insert: any column left out takes its default. */
export interface NewRows {
  threats?: Partial<Threat>[];
  iocs?: Partial<IocMatch>[];
  fims?: Partial<FimEvent>[];
  events?: Partial<SecurityEvent>[];
}

/** The rows as they were stored, defaults filled in, in the order given. */
export interface StoredRows {
  threats: Threat[];
  iocs: IocMatch[];
  fims: FimEvent[];
  events: SecurityEvent[];
}

// The server lists each table by received_at, newest first, so the seeder
// sets received_at itself: one second later for every row it inserts.
const FIRST_RECEIVED_AT = Date.UTC(2026, 0, 15, 9, 0, 0);
// The default time a row carries (timestamp_ms) is on a different hour, so
// that it cannot be mistaken for the time the row was received.
const FIRST_TIMESTAMP = Date.UTC(2026, 0, 15, 6, 0, 0);

export class Seeder {
  private inserted = 0;

  constructor(private readonly database: OwnDatabase) {}

  /**
   * Inserts rows. Within a table, a later row is newer, and every row is
   * newer than the rows of earlier calls; the dashboard lists newest first.
   */
  async add(rows: NewRows): Promise<StoredRows> {
    const complete = <T extends { timestamp_ms: number }>(defaults: T, given: Partial<T>[] = []) =>
      given.map((row) => {
        const n = this.inserted++;
        const stored: T = { ...defaults, timestamp_ms: FIRST_TIMESTAMP + n * 1000, ...row };
        return { stored, sent: { ...stored, received_at: new Date(FIRST_RECEIVED_AT + n * 1000).toISOString() } };
      });
    const threats = complete(threatDefaults, rows.threats);
    const iocs = complete(iocDefaults, rows.iocs);
    const fims = complete(fimDefaults, rows.fims);
    const events = complete(eventDefaults, rows.events);
    await this.database.insert({
      threat_detections: threats.map((r) => r.sent),
      ioc_matches: iocs.map((r) => r.sent),
      fim_events: fims.map((r) => r.sent),
      security_events: events.map((r) => r.sent),
    });
    return {
      threats: threats.map((r) => r.stored),
      iocs: iocs.map((r) => r.stored),
      fims: fims.map((r) => r.stored),
      events: events.map((r) => r.stored),
    };
  }
}

/** The order the dashboard lists rows in: newest first. */
export function newestFirst<T>(rows: T[]): T[] {
  return [...rows].reverse();
}
