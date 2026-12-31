#!/usr/bin/env python3
"""Rebuild Apps.json versions from upstream GitHub Releases.

Runs inside GitHub Actions; the repo's GITHUB_TOKEN is passed via env.
For every configured app, only release assets ending in ``.ipa`` are
collected. Versions are sorted newest-first because LiveContainer treats
versions[0] as the latest version. Other fields in Apps.json (name,
description, icon, etc.) are preserved.
"""
import json
import os
import re
import urllib.error
import urllib.request

ICON_BASE = "https://raw.githubusercontent.com/SXIE-ai/App-Store/main/icon/"

APPS = [
    {
        "upstream": "soci-art/3uFPSync-iOS",
        "bundleIdentifier": "com.sociart.fpsync",
        "icon": "3uFPSync.png",
    },
    {
        "upstream": "linqianyi-vip/ai-tongchou",
        "bundleIdentifier": "com.example.aigroup",
        "icon": "aitongchou.png",
    },
    {
        "upstream": "pxx917144686/APP",
        "bundleIdentifier": "com.pxx917144686.App",
        "icon": "app.png",
    },
    {
        "upstream": "zhosix/sidekite",
        "bundleIdentifier": "com.zhosix.sidekite",
        "icon": "sidekite.png",
    },
    {
        "upstream": "FrizzleM/SideInstaller",
        "bundleIdentifier": "com.frizzlem.sideinstaller",
        "icon": "sideinstaller.png",
    },
    {
        "upstream": "kolbicz/Cyanide-terminus",
        "bundleIdentifier": "com.zeroxjf.ios-cyanide1",
        "icon": "cyanide.png",
        # 上游 tag 是 beta-7 这类名字，真实版本号在 IPA 文件名里（Cyanide-2.0.9-beta7.ipa）
        "versionRegex": r"Cyanide-(\d+\.\d+\.\d+)",
    },
    {
        "upstream": "MartyrsBlog/playbox",
        "bundleIdentifier": "com.blmay.playbox",
        "icon": "playbox.png",
    },
]

ROOT = os.environ.get("GITHUB_WORKSPACE") or os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
OUT = os.path.join(ROOT, "Apps.json")


def api(url, attempts=5):
    headers = {
        "User-Agent": "App-Store-source-updater",
        "Accept": "application/vnd.github+json",
    }
    token = os.environ.get("GITHUB_TOKEN")
    if token:
        headers["Authorization"] = "Bearer " + token
    last = None
    for i in range(attempts):
        try:
            req = urllib.request.Request(url, headers=headers)
            with urllib.request.urlopen(req, timeout=45) as resp:
                return json.load(resp)
        except urllib.error.HTTPError as e:
            raise
        except Exception as e:
            last = e
            print("WARN: %s read attempt %d failed: %s" % (url, i + 1, e))
    raise last


def fetch_versions(cfg):
    upstream = cfg["upstream"]
    try:
        releases = api("https://api.github.com/repos/%s/releases?per_page=100" % upstream)
    except urllib.error.HTTPError as e:
        print("WARN: %s releases HTTP %s, keep existing versions" % (upstream, e.code))
        return None
    versions = []
    for rel in releases:
        if rel.get("draft"):
            continue
        date = rel.get("published_at") or rel.get("created_at")
        for asset in rel.get("assets", []):
            if not asset.get("name", "").lower().endswith(".ipa"):
                continue
            ver = rel["tag_name"].lstrip("v")
            if cfg.get("versionRegex"):
                m = re.search(cfg["versionRegex"], asset.get("name", ""))
                if m:
                    ver = m.group(1)
            versions.append({
                "version": ver,
                "date": date,
                "downloadURL": asset["browser_download_url"],
                "size": asset["size"],
                "localizedDescription": rel.get("body") or "",
            })
    versions.sort(key=lambda v: v["date"] or "", reverse=True)
    return versions


def main():
    with open(OUT, encoding="utf-8") as f:
        data = json.load(f)

    for cfg in APPS:
        versions = fetch_versions(cfg)
        if versions is None:
            continue  # upstream unavailable, keep existing versions
        if not versions:
            raise SystemExit("No .ipa assets found in upstream releases for %s" % cfg["upstream"])

        app = next((a for a in data.get("apps", []) if a.get("bundleIdentifier") == cfg["bundleIdentifier"]), None)
        if app is None:
            app = {
                "name": cfg["upstream"].split("/")[1],
                "bundleIdentifier": cfg["bundleIdentifier"],
                "developerName": cfg["upstream"].split("/")[0],
            }
            data.setdefault("apps", []).append(app)

        app["versions"] = versions
        app["iconURL"] = ICON_BASE + cfg["icon"]
        # SideStore 严格解码要求每个 app 必须有 localizedDescription
        if not app.get("localizedDescription"):
            app["localizedDescription"] = app.get("subtitle") or app.get("name") or cfg["upstream"]
        print("%s latest=%s date=%s versions=%d" % (
            cfg["bundleIdentifier"], versions[0]["version"], versions[0]["date"], len(versions)))

    with open(OUT, "w", encoding="utf-8") as f:
        json.dump(data, f, ensure_ascii=False, indent=2)
        f.write("\n")


if __name__ == "__main__":
    main()
