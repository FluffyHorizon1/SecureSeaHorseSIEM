// libFuzzer entry for the network ingest parsers.
//
// handle_client_ssl() in server/src/server.cpp dispatches v2 payloads to
// these deserializers (MSG_PROCESS_REPORT, MSG_CONN_REPORT, MSG_SESSION_REPORT,
// MSG_SOFTWARE_REPORT, MSG_FIM_REPORT, MSG_LOG_BATCH). A malformed numeric
// field on that path used to throw out of the ingest thread (2026-09-18
// review, finding 4.1). Each input is fed to every parser; a throw, an ASan
// hit, or UBSan is a failure.
//
// Two consumers behind the deserializers run on the decoded data too, as
// the server runs them: a log batch goes through ingest_log_batch (the
// auth-record parsers), and a FIM payload that holds a second report after
// the first FIM_END goes through FimMonitor::process for one device, the
// first report as the baseline, so changed paths are classified.

#include "process_monitor.h"
#include "connection_inventory.h"
#include "session_tracker.h"
#include "software_inventory.h"
#include "fim_common.h"
#include "fim_monitor.h"
#include "log_batch.h"
#include "syslog_ingestor.h"
#include "auth_log_ingest.h"

#include <cstddef>
#include <cstdint>
#include <string>

extern "C" int LLVMFuzzerTestOneInput(const uint8_t* data, size_t size) {
    const std::string payload(reinterpret_cast<const char*>(data), size);

    (void)deserialize_process_report(payload);
    (void)deserialize_connection_report(payload);
    (void)deserialize_session_report(payload);
    (void)deserialize_software_report(payload);

    FimReport fim;
    if (FimReport::deserialize(payload, fim)) {
        const size_t end = payload.find("FIM_END\n");
        FimReport next;
        if (end != std::string::npos &&
            FimReport::deserialize(payload.substr(end + 8), next)) {
            next.device_id = fim.device_id;
            FimMonitor monitor;
            (void)monitor.process(fim, "192.0.2.1");
            (void)monitor.process(next, "192.0.2.1");
        }
    }

    const LogBatch batch = deserialize_log_batch(payload);
    if (batch.device_id != 0) {
        SessionScanner scanner;
        (void)ingest_log_batch(scanner, batch, "192.0.2.1", AuthIngestHooks{});
    }
    (void)seahorse::syslog::take_syslog_frame(payload, 64 * 1024);
    (void)seahorse::syslog::SyslogIngestor::parse(payload);
    return 0;
}
