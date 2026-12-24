// =============================================================================
// syslog_hits.h -- What happens to rule hits in a collector's syslog message
// -----------------------------------------------------------------------------
// The server stores the hits and feeds the correlator itself; this adds the
// alert engine and the server log, as for an agent's log text.
//
// No incident is reported here on purpose. The only address and device id a
// syslog message has are the collector's, so the critical_response playbook
// would block and quarantine the collector instead of the affected host.
// =============================================================================
#pragma once

#include "alert_engine.h"
#include "syslog_ingestor.h"
#include "wire_auth_log.h"

#include <functional>
#include <string>
#include <vector>

namespace seahorse::syslog {

// Counts the hits towards the alert thresholds (per collector device id) and
// calls log(severity, line) once for each high or critical hit.
inline void report_syslog_hits(
    const SyslogEvent& ev, const std::vector<SecurityEvent>& hits, AlertEngine* alerts,
    const std::function<void(const std::string& severity, const std::string& line)>& log)
{
    if (hits.empty()) return;
    // The host name and the text come from the network, and a counted frame may
    // contain line breaks and terminal sequences, so both are escaped before
    // they reach alerts.log or the server log.
    std::vector<SecurityEvent> safe = hits;
    for (auto& hit : safe) hit.matched_text = escape_wire_log_field(hit.matched_text, 512);
    if (alerts) alerts->ingest(ev.device_id, ev.peer_ip, safe);
    if (!log) return;
    for (const auto& hit : safe) {
        if (hit.severity != "high" && hit.severity != "critical") continue;
        log(hit.severity, "[SYSLOG HIT] device=" + std::to_string(ev.device_id)
            + " collector=" + ev.peer_ip
            + " host=" + (ev.hostname.empty() ? std::string("-")
                                              : escape_wire_log_field(ev.hostname, 255))
            + " | " + hit.rule_name + " | " + hit.severity
            + " | " + hit.matched_text);
    }
}

} // namespace seahorse::syslog
