#ifndef SEAHORSE_EVENT_NAMES_H
#define SEAHORSE_EVENT_NAMES_H

// =============================================================================
// Source and category names shared by the detectors that emit events and the
// correlation rules and incident-response playbooks that match them.
// Producers and consumers both use these constants, so a rule or playbook
// cannot name an event that no detector emits. tests/test_correlation_rules.cpp
// checks every default rule stage and playbook trigger against what the real
// producers emit.
// =============================================================================

namespace seahorse {

// CorrEvent::source (correlation_engine.h)
namespace corr_source {
inline constexpr const char* kTraffic          = "traffic";            // TrafficClassifier
inline constexpr const char* kIoc              = "ioc";                // ThreatIntelEngine match
inline constexpr const char* kFim              = "fim";                // FimMonitor alert
inline constexpr const char* kNetworkInspector = "network_inspector";  // NetworkInspector finding
inline constexpr const char* kSession          = "session";            // auth / session events
inline constexpr const char* kProcess          = "process";            // process report
} // namespace corr_source

// Incident::source (incident_response.h)
namespace ir_source {
inline constexpr const char* kTrafficClassifier = "traffic_classifier";
inline constexpr const char* kThreatIntel       = "threat_intel";
inline constexpr const char* kFim               = "fim";
inline constexpr const char* kCorrelation       = "correlation";
} // namespace ir_source

// Event categories, used by CorrEvent::category and Incident::category.
namespace category {
// ThreatDetection::category (traffic_classifier.h)
inline constexpr const char* kDdos            = "ddos";
inline constexpr const char* kPortscan        = "portscan";
inline constexpr const char* kBruteforce      = "bruteforce";
inline constexpr const char* kExfiltration    = "exfiltration";
inline constexpr const char* kC2Beaconing     = "c2_beaconing";
inline constexpr const char* kLateralMovement = "lateral_movement";

// NetworkFinding::category (network_inspector.h)
inline constexpr const char* kDnsTunnel    = "dns_tunnel";
inline constexpr const char* kDga          = "dga";
inline constexpr const char* kProtoAnomaly = "proto_anomaly";
inline constexpr const char* kSynFlood     = "syn_flood";
inline constexpr const char* kEntropy      = "entropy";

// IoC match (threat_intel.h via server.cpp)
inline constexpr const char* kIocMatch = "ioc_match";

// Suspicious entry in a process report
inline constexpr const char* kSuspiciousProcess = "suspicious";

// Auth events. These equal auth_event_str() in session_tracker.h, which is
// shared byte-for-byte with the agent and keeps its own literals; the test
// checks that the two agree.
inline constexpr const char* kLoginSuccess   = "login_success";
inline constexpr const char* kLoginFailed    = "login_failed";
inline constexpr const char* kPrivEscalation = "priv_escalation";
} // namespace category

} // namespace seahorse

#endif
