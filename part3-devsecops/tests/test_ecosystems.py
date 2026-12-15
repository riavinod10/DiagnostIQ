import json
import sys
from pathlib import Path

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE.parent))

from agents import advisor, cpe, gate, inventory, manifests, versions, vulns

ROOT = HERE.parent


def test_version_order():
    assert versions.compare("1.1.1k", "1.1.1l", "C/C++") < 0
    assert versions.compare("1.1.1", "1.1.1k", "C/C++") < 0
    assert versions.compare("1.1.1w", "3.0.0", "C/C++") < 0
    assert versions.compare("2.0-rc1", "2.0", "Maven") < 0
    assert versions.compare("1.0-SNAPSHOT", "1.0", "Maven") < 0
    assert versions.compare("2.9.10.8", "2.9.10.1", "Maven") > 0
    assert versions.compare("29.0-jre", "32.0.0-jre", "Maven") < 0
    assert versions.compare("1.10", "1.9", "C/C++") > 0


def test_detects_each_project_kind():
    kinds = {d: inventory.run(ROOT / d) for d in ("demo-app", "demo-java", "demo-cpp")}
    assert kinds["demo-app"]["ecosystem"] == "PyPI"
    assert kinds["demo-java"]["ecosystem"] == "Maven"
    assert kinds["demo-cpp"]["ecosystem"] == "C/C++"
    java = {p["name"]: p["version"] for p in kinds["demo-java"]["packages"]}
    assert java["org.apache.logging.log4j:log4j-core"] == "2.14.1"
    assert java["com.fasterxml.jackson.core:jackson-databind"] == "2.9.10.1"
    cpp = {p["name"]: p["version"] for p in kinds["demo-cpp"]["packages"]}
    assert cpp["openssl"] == "1.1.1k" and cpp["zlib"] == "1.2.11"


def test_maven_rewrite_follows_properties():
    text = (ROOT / "demo-java" / "pom.xml").read_text(encoding="utf-8")
    new = manifests.rewrite("maven", text, {"org.apache.logging.log4j:log4j-core": "2.17.1",
                                            "org.apache.commons:commons-text": "1.10.0"})
    pkgs = {p["name"]: p["version"] for p in manifests.parse("maven", new)[0]}
    assert pkgs["org.apache.logging.log4j:log4j-core"] == "2.17.1"
    assert pkgs["org.apache.commons:commons-text"] == "1.10.0"
    assert pkgs["com.google.guava:guava"] == "29.0-jre"
    assert "<log4j.version>2.17.1</log4j.version>" in new


def test_maven_unversioned_dependency_is_reported():
    pom = """<project><dependencies><dependency><groupId>a</groupId><artifactId>b</artifactId></dependency>
    <dependency><groupId>c</groupId><artifactId>d</artifactId><version>${missing}</version></dependency></dependencies></project>"""
    pinned, loose = manifests.parse("maven", pom)
    assert not pinned and [u["name"] for u in loose] == ["a:b", "c:d"]


def test_gradle_parse_and_rewrite():
    text = """dependencies {
    implementation 'org.apache.commons:commons-text:1.9'
    implementation("com.google.guava:guava:29.0-jre")
    testImplementation group: 'junit', name: 'junit', version: '4.12'
    implementation "org.slf4j:slf4j-api:$slf4jVersion"
}
plugins { id 'java' }
"""
    pinned, loose = manifests.parse("gradle", text)
    assert {p["name"]: p["version"] for p in pinned} == {"org.apache.commons:commons-text": "1.9",
                                                         "com.google.guava:guava": "29.0-jre", "junit:junit": "4.12"}
    assert [u["name"] for u in loose] == ["org.slf4j:slf4j-api"]
    new = manifests.rewrite("gradle", text, {"org.apache.commons:commons-text": "1.10.0", "junit:junit": "4.13.1"})
    assert "commons-text:1.10.0" in new and "version: '4.13.1'" in new and "guava:29.0-jre" in new


def test_conan_txt_and_py():
    text = (ROOT / "demo-cpp" / "conanfile.txt").read_text(encoding="utf-8")
    new = manifests.rewrite("conan", text, {"openssl": "1.1.1w"})
    assert "openssl/1.1.1w" in new and "zlib/1.2.11" in new and "CMakeDeps" in new
    py = '''from conan import ConanFile

class App(ConanFile):
    requires = ("zlib/1.2.11",
                "openssl/1.1.1k@")
    tool_requires = "cmake/3.25.0"

    def requirements(self):
        self.requires("libpng/1.6.37")
        self.requires("boost/[>=1.80]")
'''
    pinned, loose = manifests.parse("conan-py", py)
    assert {p["name"]: p["version"] for p in pinned} == {"zlib": "1.2.11", "openssl": "1.1.1k", "libpng": "1.6.37"}
    assert [u["name"] for u in loose] == ["boost"]
    assert '"libpng/1.6.40"' in manifests.rewrite("conan-py", py, {"libpng": "1.6.40"})


def test_vcpkg_overrides_and_minimums():
    text = json.dumps({"name": "app", "dependencies": ["zlib", {"name": "openssl", "version>=": "1.1.1k"}, "fmt"],
                       "overrides": [{"name": "zlib", "version": "1.2.11"}]}, indent=2)
    pinned, loose = manifests.parse("vcpkg", text)
    assert {p["name"]: p["version"] for p in pinned} == {"zlib": "1.2.11", "openssl": "1.1.1k"}
    assert [u["name"] for u in loose] == ["fmt"]
    new = json.loads(manifests.rewrite("vcpkg", text, {"zlib": "1.2.13", "openssl": "1.1.1w"}))
    assert new["overrides"][0]["version"] == "1.2.13"
    assert new["dependencies"][1]["version>="] == "1.1.1w"


def _cve(cid, score, *matches):
    return {"id": cid, "status": "Analyzed", "summary": cid,
            "metrics": {"cvssMetricV31": [{"type": "Primary", "source": "nvd@nist.gov",
                                           "cvssData": {"baseScore": score, "baseSeverity": "HIGH" if score < 9 else "CRITICAL",
                                                        "vectorString": "CVSS:3.1/AV:N"}}]},
            "configurations": [{"nodes": [{"cpeMatch": list(matches)}]}]}


def test_nist_ranges_decide_affected_versions(monkeypatch):
    data = {"total": 3, "cves": [
        _cve("CVE-A", 9.8, {"vulnerable": True, "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                            "versionStartIncluding": "1.1.1", "versionEndExcluding": "1.1.1l"}),
        _cve("CVE-B", 7.5, {"vulnerable": True, "criteria": "cpe:2.3:a:openssl:openssl:*:*:*:*:*:*:*:*",
                            "versionStartIncluding": "3.0.0", "versionEndExcluding": "3.0.7"}),
        _cve("CVE-C", 5.9, {"vulnerable": True, "criteria": "cpe:2.3:a:openssl:openssl:1.1.1k:*:*:*:*:*:*:*"})]}
    monkeypatch.setattr(vulns.sources, "nvd_product", lambda v, p, offline=False: data if p == "openssl" else {"total": 0, "cves": []})
    monkeypatch.setattr(vulns.sources, "cached", lambda *a, **k: {})
    inv = {"ecosystem": "C/C++", "format": "conan", "language": "C/C++",
           "packages": [{"name": "openssl", "key": "openssl", "version": "1.1.1k"},
                        {"name": "zlib", "key": "zlib", "version": "1.2.11"},
                        {"name": "fmt", "key": "fmt", "version": "8.1.1"}], "unpinned": []}
    res = vulns.run(inv)
    assert [f["id"] for f in res["findings"]] == ["CVE-A", "CVE-C"]
    assert res["findings"][0]["fixed_in"] == "1.1.1l"
    assert {u["package"] for u in res["unchecked"]} == {"zlib", "fmt"}
    assert not gate.evaluate(res["findings"], 7.0)["passed"]
    plan = advisor.run_static(inv, res)
    assert plan["plans"][0]["target"] == "1.1.1l"
    assert plan["plans"][0]["unfixable"] == []


def test_last_affected_only_means_no_known_fix(monkeypatch):
    data = {"total": 1, "cves": [
        _cve("CVE-Z", 9.8, {"vulnerable": True, "criteria": "cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*", "versionEndIncluding": "1.2.12"}),
        _cve("CVE-Y", 7.5, {"vulnerable": True, "criteria": "cpe:2.3:a:zlib:zlib:*:*:*:*:*:*:*:*", "versionEndExcluding": "1.2.12"})]}
    monkeypatch.setattr(vulns.sources, "nvd_product", lambda v, p, offline=False: data)
    monkeypatch.setattr(vulns.sources, "cached", lambda *a, **k: {})
    inv = {"ecosystem": "C/C++", "format": "conan", "language": "C/C++",
           "packages": [{"name": "zlib", "key": "zlib", "version": "1.2.11"}], "unpinned": []}
    res = vulns.run(inv)
    z = next(f for f in res["findings"] if f["id"] == "CVE-Z")
    assert z["fixed_in"] is None and z["fixed_after"] == "1.2.12"
    plan = advisor.run_static(inv, res)["plans"][0]
    assert plan["target"] is None and plan["newer_than"] == "1.2.12"


def test_osv_fixed_version_for_maven():
    osv = {"affected": [{"package": {"ecosystem": "Maven", "name": "org.apache.logging.log4j:log4j-core"},
                         "ranges": [{"type": "ECOSYSTEM", "events": [{"introduced": "2.13.0"}, {"fixed": "2.15.0"}]},
                                    {"type": "ECOSYSTEM", "events": [{"introduced": "0"}, {"fixed": "2.12.2"}]}]}]}
    assert vulns.fixed_versions(osv, "org.apache.logging.log4j:log4j-core", "2.14.1", "Maven") == "2.15.0"


def test_cpe_products_known():
    assert ("openssl", "openssl") in cpe.products_for("openssl")
    assert cpe.products_for("fmt") == []


def test_packages_sharing_a_property_get_one_version():
    inv = inventory.run(ROOT / "demo-java")
    findings = [{"key": "org.apache.logging.log4j:log4j-core", "package": "log4j-core", "id": "A", "cvss": 10.0, "fixed_in": "2.25.4"},
                {"key": "org.apache.logging.log4j:log4j-api", "package": "log4j-api", "id": "B", "cvss": 5.9, "fixed_in": "2.25.5"}]
    plans = {p["key"]: p["target"] for p in advisor.run_static(inv, {"findings": findings})["plans"]}
    assert plans["org.apache.logging.log4j:log4j-core"] == plans["org.apache.logging.log4j:log4j-api"] == "2.25.5"
