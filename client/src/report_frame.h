#ifndef SEAHORSE_REPORT_FRAME_H
#define SEAHORSE_REPORT_FRAME_H

// =============================================================================
// SecureSeaHorse Agent -- send-or-skip check for scanner reports
// =============================================================================
// The server closes the session on a protocol-v2 payload larger than
// seahorse::wire::kMaxPayloadBytes. A report that big used to cost the whole
// session, and the next session sent the same report first again, so the
// host's later reports never arrived. The agent now checks every serialized
// report before sending it and skips one that does not fit, with an error
// that says what makes it smaller; the session and the other scanners carry
// on.
// =============================================================================

#include "wire_parse.h"

#include <cstddef>
#include <string>

// Empty when a payload of `payload_bytes` fits in one frame. Otherwise the
// error line to log for the skipped report: `report` names it, `remedy` says
// which setting shrinks it.
inline std::string report_frame_error(const std::string& report, size_t payload_bytes,
                                      const std::string& remedy) {
    if (payload_bytes <= seahorse::wire::kMaxPayloadBytes) return std::string();
    return report + " not sent: " + std::to_string(payload_bytes) +
           " bytes is more than the " + std::to_string(seahorse::wire::kMaxPayloadBytes) +
           " bytes the server accepts in one message. " + remedy;
}

#endif
