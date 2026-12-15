from agents import versions

PRODUCTS = {
    "openssl": [("openssl", "openssl")],
    "zlib": [("zlib", "zlib")],
    "libcurl": [("haxx", "curl"), ("haxx", "libcurl")],
    "curl": [("haxx", "curl"), ("haxx", "libcurl")],
    "libpng": [("libpng", "libpng")],
    "sqlite3": [("sqlite", "sqlite")],
    "sqlite": [("sqlite", "sqlite")],
    "expat": [("libexpat_project", "libexpat")],
    "libexpat": [("libexpat_project", "libexpat")],
    "libxml2": [("xmlsoft", "libxml2")],
    "libjpeg-turbo": [("libjpeg-turbo", "libjpeg-turbo")],
    "libtiff": [("libtiff", "libtiff")],
    "tiff": [("libtiff", "libtiff")],
    "freetype": [("freetype", "freetype")],
    "boost": [("boost", "boost")],
    "protobuf": [("google", "protobuf")],
    "libwebp": [("webmproject", "libwebp")],
    "nghttp2": [("nghttp2", "nghttp2")],
    "libnghttp2": [("nghttp2", "nghttp2")],
    "c-ares": [("c-ares", "c-ares")],
    "libssh2": [("libssh2", "libssh2")],
    "pcre2": [("pcre", "pcre2")],
    "libarchive": [("libarchive", "libarchive")],
    "openjpeg": [("uclouvain", "openjpeg")],
    "mbedtls": [("arm", "mbed_tls")],
    "libuv": [("libuv", "libuv")],
    "ffmpeg": [("ffmpeg", "ffmpeg")],
    "xz_utils": [("tukaani", "xz")],
    "liblzma": [("tukaani", "xz")],
    "bzip2": [("bzip", "bzip2")],
    "zstd": [("facebook", "zstandard")],
    "lz4": [("lz4_project", "lz4")],
    "libevent": [("libevent_project", "libevent")],
    "grpc": [("grpc", "grpc")],
    "tinyxml2": [("leethomason", "tinyxml2")],
    "libyaml": [("pyyaml", "libyaml")],
    "giflib": [("giflib_project", "giflib")],
    "libsodium": [("libsodium_project", "libsodium")],
    "jansson": [("jansson_project", "jansson")],
}


def products_for(name):
    return PRODUCTS.get(name.lower().split("[", 1)[0], [])


def _cpe_parts(criteria):
    parts = criteria.split(":")
    while len(parts) < 13:
        parts.append("*")
    return parts


def _cmp(a, b):
    return versions.compare(a, b, "C/C++")


def match(entry, vendor, product, version):
    if not entry.get("vulnerable", True):
        return None
    p = _cpe_parts(entry.get("criteria", ""))
    if p[3].lower() != vendor or p[4].lower() != product:
        return None
    exact, update = p[5], p[6]
    ranged = any(entry.get(k) for k in ("versionStartIncluding", "versionStartExcluding",
                                        "versionEndIncluding", "versionEndExcluding"))
    if exact not in ("*", "-", "") and not ranged:
        full = exact + (update if update not in ("*", "-", "") else "")
        return {"fixed": None, "after": full} if _cmp(full, version) == 0 else None
    if not ranged:
        return None
    si, se = entry.get("versionStartIncluding"), entry.get("versionStartExcluding")
    ei, ee = entry.get("versionEndIncluding"), entry.get("versionEndExcluding")
    if si and _cmp(version, si) < 0:
        return None
    if se and _cmp(version, se) <= 0:
        return None
    if ei and _cmp(version, ei) > 0:
        return None
    if ee and _cmp(version, ee) >= 0:
        return None
    return {"fixed": ee, "after": None if ee else ei}


def affects(cve, vendor, product, version):
    fixes, afters, hit = [], [], False
    for conf in cve.get("configurations", []) or []:
        for node in conf.get("nodes", []) or []:
            for entry in node.get("cpeMatch", []) or []:
                m = match(entry, vendor, product, version)
                if m is not None:
                    hit = True
                    if m["fixed"]:
                        fixes.append(m["fixed"])
                    elif m["after"]:
                        afters.append(m["after"])
    if not hit:
        return None
    fixed = versions.lowest(fixes, "C/C++")
    return {"fixed": fixed, "after": None if fixed else versions.highest(afters, "C/C++")}


def slim(cve, vendor, product):
    keep = []
    for conf in cve.get("configurations", []) or []:
        nodes = []
        for node in conf.get("nodes", []) or []:
            ms = [m for m in node.get("cpeMatch", []) or []
                  if _cpe_parts(m.get("criteria", ""))[3].lower() == vendor and _cpe_parts(m.get("criteria", ""))[4].lower() == product]
            if ms:
                nodes.append({"cpeMatch": ms})
        if nodes:
            keep.append({"nodes": nodes})
    desc = next((d.get("value", "") for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    return {"id": cve.get("id"), "status": cve.get("vulnStatus"), "summary": desc.split("\n")[0][:240],
            "metrics": cve.get("metrics", {}), "configurations": keep}
