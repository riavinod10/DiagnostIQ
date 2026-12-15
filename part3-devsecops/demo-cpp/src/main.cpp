#include <curl/curl.h>
#include <fmt/core.h>
#include <openssl/opensslv.h>
#include <png.h>
#include <sqlite3.h>
#include <zlib.h>

int main() {
    curl_global_init(CURL_GLOBAL_DEFAULT);
    fmt::print("OpenSSL {}\n", OPENSSL_VERSION_TEXT);
    fmt::print("zlib {}\n", zlibVersion());
    fmt::print("libcurl {}\n", curl_version());
    fmt::print("libpng {}\n", png_get_libpng_ver(nullptr));
    fmt::print("SQLite {}\n", sqlite3_libversion());
    curl_global_cleanup();
    return 0;
}
