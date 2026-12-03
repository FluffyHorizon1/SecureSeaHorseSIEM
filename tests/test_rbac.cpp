// RbacManager's file store (users.db, tenants.db, audit.log). Every block
// drives the real RbacManager against a scratch directory under the working
// directory. A second RbacManager on the same files stands for
// `SeaHorseServer --create-admin` run while the server is up, and a fresh one
// for what the next server start loads.
#include "test_util.h"
#include "rbac.h"

#include <cstdio>
#include <filesystem>
#include <fstream>
#include <string>
#include <system_error>
#include <vector>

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
    {   // users.db is a directory: the temporary file is written, the rename
        // fails, and the temporary file is removed again
        const std::string dir = fresh_dir("rbac_test_rename");
        const auto rc = cfg_in(dir);
        fs::create_directories(rc.users_file);
        RbacManager rbac(rc);
        CHECK(rbac.create_tenant("default", "Default"));
        CHECK(!rbac.create_user("admin@example.test", "admin-password", "default", Role::ADMIN));
        CHECK(strays(dir).empty());
    }

    std::error_code ec;
    for (const char* d : {"rbac_test_store", "rbac_test_unwritable", "rbac_test_rename"})
        fs::remove_all(d, ec);
    TEST_MAIN_RETURN();
}
