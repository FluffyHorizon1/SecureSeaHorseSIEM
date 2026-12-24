#ifndef SEAHORSE_EVENT_ROUTING_H
#define SEAHORSE_EVENT_ROUTING_H

// =============================================================================
// Detector output -> CorrEvent and IR Incident. server.cpp builds the
// correlation events it feeds, and the incidents that playbooks match on by
// source or category, from these functions. The tests call the same
// functions, so the records under test are the ones the server produces
// (server.cpp holds main() and cannot be included by a test). Names come from
// event_names.h.
// =============================================================================

#include "event_names.h"
#include "correlation_engine.h"
#include "incident_response.h"
#include "traffic_classifier.h"
#include "threat_intel.h"
#include "fim_monitor.h"
#include "network_inspector.h"

#include <cstddef>
#include <cstdint>
#include <string>
#include <vector>

// TrafficClassifier detection (process_report).
inline CorrEvent corr_event_from_threat(const ThreatDetection& t) {
    CorrEvent ce;
    ce.device_id    = t.device_id;
    ce.timestamp_ms = t.timestamp_ms;
    ce.source       = seahorse::corr_source::kTraffic;
    ce.category     = t.category;
    ce.severity     = t.severity;
    ce.machine_ip   = t.machine_ip;
    ce.detail       = t.description;
    return ce;
}

// IoC feed hit in a telemetry report (process_report).
inline CorrEvent corr_event_from_ioc(int32_t device_id, int64_t timestamp_ms,
                                     const std::string& machine_ip, const IoCMatch& m) {
    CorrEvent ce;
    ce.device_id    = device_id;
    ce.timestamp_ms = timestamp_ms;
    ce.source       = seahorse::corr_source::kIoc;
    ce.category     = seahorse::category::kIocMatch;
    ce.severity     = m.ioc.severity;
    ce.machine_ip   = machine_ip;
    ce.indicator    = m.ioc.value;
    ce.detail       = m.ioc.description;
    return ce;
}

// fim_added, fim_modified or fim_deleted
inline std::string fim_event_category(FimChangeType t) {
    return "fim_" + fim_change_str(t);
}

// One FIM change. server.cpp feeds a report through
// corr_events_from_fim_alerts() below, which builds on this.
inline CorrEvent corr_event_from_fim(const FimAlert& a) {
    CorrEvent ce;
    ce.device_id    = a.device_id;
    ce.timestamp_ms = a.timestamp_ms;
    ce.source       = seahorse::corr_source::kFim;
    ce.category     = fim_event_category(a.change_type);
    ce.severity     = a.severity;
    ce.machine_ip   = a.machine_ip;
    ce.indicator    = a.path;
    ce.detail       = a.description;
    return ce;
}

// The alerts of one FIM report (process_fim_report) as correlation events:
// one per kind of change and severity, not one per file. A single report can
// carry thousands of changes (a package upgrade, a restored directory), the
// correlator checks each event it is given against its whole window, and a
// rule stage only asks whether a device saw a change of some kind and
// severity. Each event keeps the first such path as its indicator and says
// how many files it stands for.
inline std::vector<CorrEvent> corr_events_from_fim_alerts(const std::vector<FimAlert>& alerts) {
    std::vector<CorrEvent> events;
    std::vector<size_t> files;
    for (const auto& a : alerts) {
        const std::string category = fim_event_category(a.change_type);
        size_t i = 0;
        while (i < events.size() &&
               !(events[i].device_id == a.device_id &&
                 events[i].category == category &&
                 events[i].severity == a.severity)) {
            ++i;
        }
        if (i == events.size()) {
            events.push_back(corr_event_from_fim(a));
            files.push_back(1);
        } else {
            ++files[i];
        }
    }
    for (size_t i = 0; i < events.size(); ++i) {
        if (files[i] > 1)
            events[i].detail += " (+" + std::to_string(files[i] - 1) + " more in this report)";
    }
    return events;
}

// NetworkInspector finding (process_report).
inline CorrEvent corr_event_from_network_finding(const NetworkFinding& nf) {
    CorrEvent ce;
    ce.device_id    = nf.device_id;
    ce.timestamp_ms = nf.timestamp_ms;
    ce.source       = seahorse::corr_source::kNetworkInspector;
    ce.category     = nf.category;
    ce.severity     = nf.severity;
    ce.machine_ip   = nf.machine_ip;
    ce.indicator    = nf.indicator;
    ce.detail       = nf.description;
    return ce;
}

// The evidence stored for a finding. DNS findings carry no snippet, and
// sub_type holds only the first 128 characters of a name, so the whole name is
// kept here.
inline const std::string& network_finding_evidence(const NetworkFinding& nf) {
    return nf.raw_evidence.empty() ? nf.indicator : nf.raw_evidence;
}

// Process flagged suspicious in a process report (process_process_report).
inline CorrEvent corr_event_from_suspicious_process(int32_t device_id, int64_t timestamp_ms,
                                                    const std::string& peer_ip,
                                                    const std::string& process_name,
                                                    const std::string& reason) {
    CorrEvent ce;
    ce.device_id    = device_id;
    ce.timestamp_ms = timestamp_ms;
    ce.source       = seahorse::corr_source::kProcess;
    ce.category     = seahorse::category::kSuspiciousProcess;
    ce.severity     = "high";
    ce.machine_ip   = peer_ip;
    ce.indicator    = process_name;
    ce.detail       = reason;
    return ce;
}

// ---- IR incidents -----------------------------------------------------------

// TrafficClassifier detection (process_report).
inline Incident incident_from_threat(const ThreatDetection& t) {
    Incident inc;
    inc.device_id    = t.device_id;
    inc.timestamp_ms = t.timestamp_ms;
    inc.machine_ip   = t.machine_ip;
    inc.source       = seahorse::ir_source::kTrafficClassifier;
    inc.category     = t.category;
    inc.severity     = t.severity;
    inc.mitre_id     = t.mitre_id;
    inc.description  = t.description;
    return inc;
}

// IoC feed hit in a telemetry report (process_report).
inline Incident incident_from_ioc(int32_t device_id, int64_t timestamp_ms,
                                  const std::string& machine_ip, const IoCMatch& m) {
    Incident inc;
    inc.device_id    = device_id;
    inc.timestamp_ms = timestamp_ms;
    inc.machine_ip   = machine_ip;
    inc.source       = seahorse::ir_source::kThreatIntel;
    inc.category     = seahorse::category::kIocMatch;
    inc.severity     = m.ioc.severity;
    inc.mitre_id     = m.ioc.mitre_id;
    inc.description  = m.ioc.description;
    inc.ioc_value    = m.ioc.value;
    return inc;
}

// FIM change (process_fim_report).
inline Incident incident_from_fim(const FimAlert& a) {
    Incident inc;
    inc.device_id    = a.device_id;
    inc.timestamp_ms = a.timestamp_ms;
    inc.machine_ip   = a.machine_ip;
    inc.source       = seahorse::ir_source::kFim;
    inc.category     = fim_event_category(a.change_type);
    inc.severity     = a.severity;
    inc.mitre_id     = a.mitre_id;
    inc.description  = a.description;
    inc.file_path    = a.path;
    return inc;
}

// Correlated incident (the CorrelationEngine callback in server.cpp main()).
// machine_ip is set only when one device is involved.
inline Incident incident_from_correlation(const CorrelatedIncident& c) {
    Incident inc;
    inc.device_id    = c.device_ids.empty() ? 0 : c.device_ids[0];
    inc.timestamp_ms = c.first_seen_ms;
    inc.machine_ip   = c.machine_ip;
    inc.source       = seahorse::ir_source::kCorrelation;
    inc.category     = c.rule_name;
    inc.severity     = c.severity;
    inc.mitre_id     = c.mitre_technique;
    inc.description  = c.description;
    return inc;
}

#endif
