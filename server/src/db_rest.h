#ifndef DB_REST_H
#define DB_REST_H

// =============================================================================
// SecureSeaHorse SIEM -- database result -> REST answer
// =============================================================================
// An empty list means "nothing found". A database that did not answer must not
// look like that, neither to the dashboard nor to a script that polls.
// =============================================================================

#include "db_layer.h"
#include "rest_server.h"

inline HttpResponse db_response(const DbQueryResult& r) {
    if (r.status == DbStatus::Ok) return HttpResponse::json(r.json);
    return HttpResponse::error(503, "database unavailable or query failed; see the server log");
}

// A hunt can also be one that PostgreSQL refuses. Its own message names tables
// and columns, so that goes to the server log only.
inline HttpResponse hunt_response(const DbQueryResult& r) {
    if (r.status == DbStatus::Rejected)
        return HttpResponse::error(400, "the database cannot run this hunt; "
                                        "check that each value fits its field");
    return db_response(r);
}

// "There is no such alert" and "ask again later" are two things: a script that
// labels alerts drops a label for the first one only.
inline HttpResponse label_response(PgStore::LabelResult r) {
    if (r == PgStore::LabelResult::Done) return HttpResponse::json("{\"ok\":true}");
    if (r == PgStore::LabelResult::NoSuchAlert) return HttpResponse::error(404, "alert not found");
    return HttpResponse::error(503, "database unavailable or query failed; see the server log");
}

#endif
