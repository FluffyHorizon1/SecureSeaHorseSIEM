// RbacManager's file store (users.db, tenants.db, audit.log) and its login
// path. Every block drives the real RbacManager against a scratch directory
// under the working directory. A second RbacManager on the same files
// stands for `SeaHorseServer --create-admin` run while the server is up, and
// a fresh one for what the next server start loads.
#include "test_util.h"
#include "rbac.h"

#include <algorithm>
#include <chrono>
#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

#ifndef _WIN32
#include <sys/stat.h>
#include <sys/types.h>
#endif

namespace fs = std::filesystem;

static RbacManager::Config cfg_in(const std::string& dir) {
    RbacManager::Config rc;
    // Any value of 32 bytes or more signs the test tokens. It is built here
    // so that this file holds no literal a secret scanner would flag.
    rc.secret       = std::string(48, 'k');
    rc.users_file   = dir + "/users.db";
    rc.tenants_file = dir + "/tenants.db";
    rc.audit_log    = dir + "/audit.log";
    return rc;
}

static std::string fresh_dir(const std::string& name) {
    std::error_code ec;
    fs::remove_all(name, ec);
    fs::create_directories(name);
    return name;
}

// Entries of `dir` other than the store files themselves (temporary files
// left behind by a write).
static std::vector<std::string> strays(const std::string& dir) {
    std::vector<std::string> out;
    for (const auto& e : fs::directory_iterator(dir)) {
        const std::string n = e.path().filename().string();
        if (n != "users.db" && n != "tenants.db" && n != "audit.log") out.push_back(n);
    }
    return out;
}

static std::vector<std::string> read_lines(const std::string& path) {
    std::vector<std::string> out;
    std::ifstream f(path);
    std::string line;
    while (std::getline(f, line)) out.push_back(line);
    return out;
}

static size_t count_char(const std::string& s, char c) {
    size_t n = 0;
    for (char x : s) if (x == c) ++n;
    return n;
}

static double login_ms(RbacManager& rbac, const std::string& user) {
    const auto t0 = std::chrono::steady_clock::now();
    const bool ok = rbac.login(user, "definitely-wrong", "198.51.100.9").success;
    const auto t1 = std::chrono::steady_clock::now();
    CHECK(!ok);
    return std::chrono::duration<double, std::milli>(t1 - t0).count();
}

#ifndef _WIN32
static unsigned mode_of(const std::string& path) {
    struct stat st {};
    if (::stat(path.c_str(), &st) != 0) return 07777u;   // missing: never a valid mode
    return static_cast<unsigned>(st.st_mode & 07777);
}
#endif

int main() {
    std::printf("test_rbac\n");

    // ---- a successful login does not rewrite users.db ------------------------
    // RbacManager reads the files once. login() used to rewrite users.db from
    // that start-up copy, deleting an admin created with --create-admin while
    // the server ran and re-enabling an account disabled on disk.
    {
        const std::string dir = fresh_dir("rbac_test_store");
        const auto rc = cfg_in(dir);
        {
            RbacManager cli(rc);
            CHECK(cli.create_tenant("default", "Default"));
            CHECK(cli.create_user("first@example.test", "first-password", "default", Role::ADMIN));
            CHECK(cli.create_user("other@example.test", "other-password", "default", Role::VIEWER));
        }
        RbacManager server(rc);                     // the running service
        {
            RbacManager cli(rc);                    // --create-admin while it runs
            CHECK(cli.create_user("second@example.test", "second-password", "default", Role::ADMIN));
            CHECK(cli.disable_user("first@example.test"));
        }
        CHECK(server.login("other@example.test", "other-password", "198.51.100.9").success);

        RbacManager restarted(rc);                  // what the next start loads
        std::printf("    accounts on disk after a login on the running server: %zu\n",
                    restarted.user_count());
        CHECK(restarted.user_count() == 3u);
        CHECK(restarted.login("second@example.test", "second-password", "198.51.100.9").success);
        CHECK(!restarted.login("first@example.test", "first-password", "198.51.100.9").success);
        CHECK(strays(dir).empty());                 // no temporary file left behind
    }

    // ---- a store that cannot be written is reported, not hidden --------------
    // create_user() and create_tenant() returned true when nothing reached the
    // disk, so --create-admin printed "[OK] Admin user created" and a password
    // for an account that did not exist after a restart.
    {
        const std::string dir = fresh_dir("rbac_test_unwritable");
        { std::ofstream blocker(dir + "/notadir"); blocker << "x"; }   // a file, not a directory
        RbacManager::Config rc = cfg_in(dir);
        rc.users_file = dir + "/notadir/users.db";
        {
            RbacManager rbac(rc);
            CHECK(rbac.create_tenant("default", "Default"));             // tenants.db is writable
            const bool created = rbac.create_user("admin@example.test", "admin-password",
                                                  "default", Role::ADMIN);
            std::printf("    create_user() with an unwritable users.db: %s\n",
                        created ? "reported success" : "reported failure");
            CHECK(!created);
            CHECK(rbac.user_count() == 0u);          // not kept in memory either
        }
        CHECK(RbacManager(rc).user_count() == 0u);
        rc.tenants_file = dir + "/notadir/tenants.db";
        {
            RbacManager rbac(rc);
            CHECK(!rbac.create_tenant("other", "Other"));
            CHECK(rbac.tenant_count() == 0u);
        }
    }
    {   // users.db turns into a directory after start-up: the temporary file
        // is written, the rename fails, and the temporary file is removed again
        const std::string dir = fresh_dir("rbac_test_rename");
        const auto rc = cfg_in(dir);
        RbacManager rbac(rc);
        CHECK(!rbac.store_unreadable());             // no files yet: an empty store
        CHECK(rbac.create_tenant("default", "Default"));
        fs::create_directories(rc.users_file);
        CHECK(!rbac.create_user("admin@example.test", "admin-password", "default", Role::ADMIN));
        CHECK(strays(dir).empty());
    }

    // ---- a store that exists but cannot be read is never replaced ------------
    // A users.db the process could not read used to load as an empty store,
    // and the replace-by-rename needs only the directory: --create-admin run
    // by an account that could write rbac/ but not read its files deleted
    // every other account and tenant and still printed [OK].
    {   // a users.db that is a directory cannot be read at start-up
        const std::string dir = fresh_dir("rbac_test_isdir");
        const auto rc = cfg_in(dir);
        fs::create_directories(rc.users_file);
        RbacManager rbac(rc);
        CHECK(rbac.store_unreadable());
        CHECK(!rbac.create_tenant("default", "Default"));
        CHECK(!fs::exists(rc.tenants_file));
        CHECK(strays(dir).empty());
    }
#ifndef _WIN32
    {   // a users.db this account may not read
        const std::string dir = fresh_dir("rbac_test_unreadable");
        const auto rc = cfg_in(dir);
        {
            RbacManager seed(rc);
            CHECK(seed.create_tenant("default", "Default"));
            CHECK(seed.create_tenant("acme", "Acme"));
            CHECK(seed.create_user("first@example.test", "first-password", "default", Role::ADMIN));
            CHECK(seed.create_user("second@example.test", "second-password", "acme", Role::VIEWER));
        }
        const std::vector<std::string> users_before = read_lines(rc.users_file);
        const std::vector<std::string> tenants_before = read_lines(rc.tenants_file);
        CHECK(users_before.size() == 3u);             // header + two accounts
        CHECK(::chmod(rc.users_file.c_str(), 0) == 0);
        if (std::ifstream(rc.users_file).is_open()) {
            // root, or an account that may override file permissions
            std::printf("    skipped: this account can read a mode-000 file\n");
        } else {
            RbacManager rbac(rc);
            std::printf("    unreadable users.db: store_unreadable=%d users=%zu tenants=%zu\n",
                        rbac.store_unreadable() ? 1 : 0, rbac.user_count(), rbac.tenant_count());
            CHECK(rbac.store_unreadable());
            CHECK(rbac.user_count() == 0u);
            CHECK(!rbac.create_tenant("other", "Other"));
            CHECK(!rbac.create_user("admin@example.test", "admin-password", "default", Role::ADMIN));
            CHECK(strays(dir).empty());
        }
        CHECK(::chmod(rc.users_file.c_str(), 0600) == 0);
        CHECK(read_lines(rc.users_file) == users_before);       // both accounts still there
        CHECK(read_lines(rc.tenants_file) == tenants_before);
        RbacManager readable(rc);
        CHECK(!readable.store_unreadable());
        CHECK(readable.user_count() == 2u);
        CHECK(readable.tenant_count() == 2u);
    }
#endif

    // ---- audit.log: one event, one record -----------------------------------
    // The username of a failed login reached audit.log as received. It comes
    // from the unauthenticated POST /api/auth/login body, where json_field()
    // turns \n into a newline, so one request could append a well-formed
    // "login ok" record of its choosing, and a '|' shifted the columns.
    {
        const std::string dir = fresh_dir("rbac_test_audit");
        const auto rc = cfg_in(dir);
        RbacManager rbac(rc);
        const std::string forged =
            "1796300000000|admin@example.test|default|login|ok|203.0.113.77|token issued";
        CHECK(!rbac.login("nobody\n" + forged + "\n1796300000001|x\r", "p", "198.51.100.9").success);
        rbac.audit("login", "a|b|c", "default", "198.51.100.9", false, "detail|with\nnewline");
        rbac.audit("login", std::string(64 * 1024, 'A'), "", "198.51.100.9", false, "long name");
        const auto lines = read_lines(rc.audit_log);
        std::printf("    audit.log after three events: %zu line(s)\n", lines.size());
        for (const auto& l : lines) std::printf("      | %.90s\n", l.c_str());
        CHECK(lines.size() == 3u);
        for (const auto& l : lines) {
            CHECK(l.rfind("1796300000000|", 0) != 0);  // no record of the sender's making
            CHECK(count_char(l, '|') == 6u);          // seven fields, as written
            CHECK(l.size() < 2048u);                  // every field is capped
        }
    }
    // ---- the field filter, and what the login endpoint accepts ----------------
    CHECK(rbac_audit_field("a|b\nc\rd\te") == "a?b?c?d?e");
    CHECK(rbac_audit_field(std::string("nul\0x", 5)) == "nul?x");
    CHECK(rbac_audit_field(std::string(300, 'x')).size() == kRbacFieldMax);
    CHECK(rbac_audit_field("caf\xc3\xa9@example.test") == "caf\xc3\xa9@example.test");  // UTF-8 kept
    CHECK(rbac_username_acceptable("admin@example.test"));
    CHECK(rbac_username_acceptable(std::string(kRbacFieldMax, 'a')));
    CHECK(!rbac_username_acceptable(std::string(kRbacFieldMax + 1, 'a')));
    CHECK(!rbac_username_acceptable(""));
    CHECK(!rbac_username_acceptable("nobody\nadmin"));
    CHECK(!rbac_username_acceptable("nobody\radmin"));
    CHECK(!rbac_username_acceptable("tab\there"));
    CHECK(!rbac_username_acceptable(std::string("nul\0byte", 8)));
    CHECK(!rbac_username_acceptable("del\x7f"));

#ifndef _WIN32
    // ---- the store is private to the account that writes it ------------------
    // users.db holds every salt and PBKDF2 hash. The files were created with
    // the umask (0644 under the usual 022) in a 0755 directory. With umask 0
    // here, any mode wider than 0600/0700 can only have come from the code.
    {
        const mode_t saved_umask = ::umask(0);
        const std::string dir = fresh_dir("rbac_test_modes");
        const auto rc = cfg_in(dir + "/rbac/nested");
        const unsigned parent_before = mode_of(dir);
        CHECK(rbac_ensure_parent_dir(rc.users_file));
        std::printf("    new store directories: %04o %04o\n",
                    mode_of(dir + "/rbac"), mode_of(dir + "/rbac/nested"));
        CHECK(mode_of(dir + "/rbac") == 0700u);
        CHECK(mode_of(dir + "/rbac/nested") == 0700u);
        CHECK(mode_of(dir) == parent_before);         // an existing directory is left alone
        {
            RbacManager rbac(rc);
            CHECK(rbac.create_tenant("default", "Default"));
            CHECK(rbac.create_user("admin@example.test", "admin-password", "default", Role::ADMIN));
            CHECK(!rbac.login("nobody@example.test", "x", "198.51.100.9").success);   // audit.log
            std::printf("    users.db %04o  tenants.db %04o  audit.log %04o\n",
                        mode_of(rc.users_file), mode_of(rc.tenants_file), mode_of(rc.audit_log));
            CHECK(mode_of(rc.users_file) == 0600u);
            CHECK(mode_of(rc.tenants_file) == 0600u);
            CHECK(mode_of(rc.audit_log) == 0600u);

            // files an earlier version left world-readable are tightened when written
            ::chmod(rc.users_file.c_str(), 0644);
            ::chmod(rc.audit_log.c_str(), 0644);
            CHECK(rbac.create_user("second@example.test", "second-password", "default", Role::VIEWER));
            CHECK(!rbac.login("nobody@example.test", "x", "198.51.100.9").success);
            std::printf("    after a rewrite: users.db %04o  audit.log %04o\n",
                        mode_of(rc.users_file), mode_of(rc.audit_log));
            CHECK(mode_of(rc.users_file) == 0600u);
            CHECK(mode_of(rc.audit_log) == 0600u);
        }
        ::umask(saved_umask);
    }
#endif

    // ---- the time to refuse a login does not tell which usernames exist ------
    // login() returned before the PBKDF2 hash for an unknown or disabled
    // account: a wrong password took ~0.2 s for a real account and well under
    // a millisecond otherwise, the same 401 either way.
    {
        const std::string dir = fresh_dir("rbac_test_timing");
        const auto rc = cfg_in(dir);
        RbacManager rbac(rc);
        CHECK(rbac.create_tenant("default", "Default"));
        CHECK(rbac.create_user("admin@example.test", "admin-password", "default", Role::ADMIN));
        CHECK(rbac.create_user("gone@example.test", "gone-password", "default", Role::VIEWER));
        CHECK(rbac.disable_user("gone@example.test"));
        double known = 1e18, unknown = 1e18, disabled = 1e18;
        for (int i = 0; i < 3; ++i) {                 // interleaved; the fastest of each
            known    = (std::min)(known,    login_ms(rbac, "admin@example.test"));
            unknown  = (std::min)(unknown,  login_ms(rbac, "nobody@example.test"));
            disabled = (std::min)(disabled, login_ms(rbac, "gone@example.test"));
        }
        std::printf("    wrong password: existing %.3f ms, unknown %.3f ms, disabled %.3f ms\n",
                    known, unknown, disabled);
        // Every path runs the same hash now; a factor of 4 leaves room for noise.
        CHECK(unknown * 4.0 > known);
        CHECK(disabled * 4.0 > known);
    }

    std::error_code ec;
    for (const char* d : {"rbac_test_store", "rbac_test_unwritable", "rbac_test_rename",
                          "rbac_test_audit", "rbac_test_modes", "rbac_test_timing"})
        fs::remove_all(d, ec);
    TEST_MAIN_RETURN();
}
