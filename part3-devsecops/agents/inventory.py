from agents import manifests


def find_manifest(project):
    return manifests.find(project)["path"]


def parse(text):
    return manifests.parse_requirements(text)


def run(project):
    m = manifests.find(project)
    packages, unpinned = manifests.parse(m["format"], m["path"].read_text(encoding="utf-8"))
    return {"agent": "inventory", "manifest": str(m["path"]), "format": m["format"], "ecosystem": m["ecosystem"],
            "language": m["language"], "packages": packages, "unpinned": unpinned}
