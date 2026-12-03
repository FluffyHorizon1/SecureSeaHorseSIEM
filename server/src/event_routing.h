#ifndef SEAHORSE_EVENT_ROUTING_H
#define SEAHORSE_EVENT_ROUTING_H

// =============================================================================
// Detector output -> CorrEvent. server.cpp builds every correlation event it
// feeds from these functions, and the tests call the same functions, so the
// records under test are the ones the server produces (server.cpp holds main()
// and cannot be included by a test). Names come from event_names.h.
// =============================================================================

#include "event_names.h"
#include "correlation_engine.h"
#include "traffic_classifier.h"
#include "threat_intel.h"
#include "fim_monitor.h"
#include "network_inspector.h"

#include <cstdint>
#include <string>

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

// FIM change (process_fim_report). The category is the one the IR incident
// carries: fim_added, fim_modified or fim_deleted.
inline CorrEvent corr_event_from_fim(const FimAlert& a) {
    CorrEvent ce;
    ce.device_id    = a.device_id;
    ce.timestamp_ms = a.timestamp_ms;
    ce.source       = seahorse::corr_source::kFim;
    ce.category     = "fim_" + fim_change_str(a.change_type);
    ce.severity     = a.severity;
    ce.machine_ip   = a.machine_ip;
    ce.indicator    = a.path;
    ce.detail       = a.description;
    return ce;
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

#endif
