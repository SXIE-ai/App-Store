#!/usr/bin/env python3
"""Rebuild Apps.json from upstream soci-art/3uFPSync-iOS GitHub Releases.

Runs inside GitHub Actions; the repo's GITHUB_TOKEN is passed via env.
Only the `versions` array of the 3uFPSync app is replaced, while the
icon and all other metadata in Apps.json are preserved. Versions are
sorted newest-first because LiveContainer treats versions[0] as latest.
"""
import json
import os
import urllib.request

UPSTREAM = "soci-art/3uFPSync-iOS"
BUNDLE_ID = "com.sociart.fpsync"
ICON_URL = "https://raw.githubusercontent.com/SXIE-ai/App-Store/main/icon/3uFPSync.png"
ROOT = os.environ.get("GITHUB_WORKSPACE") or os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
OUT = os.path.join(ROOT, "Apps.json")


def api(url):
    headers = {
        "User-Agent": "App-Store-source-updater",
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    req = urllib.request.Request(url, headers=headers)
    with urllib.request.urlopen(req, timeout=30) as resp:
        return json.load(resp)


def main():
    releases = api("https://api.github.com/repos/%s/releases?per_page=100" % UPSTREAM)
    versions = []
    for rel in releases:
        if rel.get("draft"):
            continue
        date = rel.get("published_at") or rel.get("created_at")
        for asset in rel.get("assets", []):
            if not asset["name"].lower().endswith(".ipa"):
                continue
            versions.append({
                "version": rel["tag_name"].lstrip("v"),
                "date": date,
                "downloadURL": asset["browser_download_url"],
                "size": asset["size"],
                "localizedDescription": rel.get("body") or "",
            })
    versions.sort(key=lambda v: v["date"] or "", reverse=True)
    if not versions:
        raise SystemExit("No .ipa assets found in upstream releases")

    with open(OUT, encoding="utf-8") as f:
        data = json.load(f)
    app = next(a for a in data["apps"] if a["bundleIdentifier"] == BUNDLE_ID)
    app["versions"] = versions
    app["iconURL"] = ICON_URL
    data["iconURL"] = ICON_URL

    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")
    print("latest=%s date=%s versions=%d" % (versions[0]["version"], versions[0]["date"], len(versions)))


if __name__ == "__main__":
    main()
