// libFuzzer entry for the network ingest parsers.
//
// handle_client_ssl() in server/src/server.cpp dispatches v2 payloads to
// these deserializers (MSG_PROCESS_REPORT, MSG_CONN_REPORT, MSG_SESSION_REPORT,
// MSG_SOFTWARE_REPORT, MSG_FIM_REPORT, MSG_LOG_BATCH). A malformed numeric
// field on that path used to throw out of the ingest thread (2026-09-18
// review, finding 4.1). Each input is fed to every parser; a throw, an ASan
// hit, or UBSan is a failure.

#include "process_monitor.h"
#include "connection_inventory.h"
#include "session_tracker.h"
#include "software_inventory.h"
#include "fim_common.h"
#include "log_batch.h"
#include "syslog_ingestor.h"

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
    (void)FimReport::deserialize(payload, fim);

    (void)deserialize_log_batch(payload);
    (void)seahorse::syslog::take_syslog_frame(payload, 64 * 1024);
    (void)seahorse::syslog::SyslogIngestor::parse(payload);
    return 0;
}
