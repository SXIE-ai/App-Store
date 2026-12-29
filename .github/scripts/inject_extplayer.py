#!/usr/bin/env python3
"""上游 JavDB 发新版时，自动把 JDBExtPlayer.dylib 注入官方 IPA 并更新手工条目。

设计要点（带失败校验）：
  * dylib 是预编译好、随仓库提交的，runner 上不需要 clang / iOS SDK。
  * 官方 IPA 下载后先做完整性校验（size / zip 结构 / Mach-O 头部空隙 / hook 目标字符串 / Bundle ID），
    任何一项不满足就报错退出，绝不产出一个「看着像成功」的坏包。
  * 新 IPA 先写到临时文件，全部校验通过后才落进 ipa/ 并改 Apps.json；
    失败时工作区保持干净，commit 步骤不会把半成品提交上去。
  * 手工条目始终只有一个版本；旧版 extplayer IPA 会被删除，避免 14MB 文件越积越多。

用法：
  python3 inject_extplayer.py [--source-ipa /path/to/local.ipa]
默认从上游 bdvajstudio/javdb 的最新 Release 下载官方 IPA（不再依赖 Apps.json 里的官方条目）；--source-ipa 供本地验证用。
"""
import argparse
import json
import os
import plistlib
import shutil
import struct
import sys
import tempfile
import urllib.request
import zipfile

ROOT = os.environ.get("GITHUB_WORKSPACE") or os.path.dirname(
    os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
)
APPS_JSON = os.path.join(ROOT, "Apps.json")
IPA_DIR = os.path.join(ROOT, "ipa")
DYLIB = os.path.join(ROOT, ".github", "scripts", "javdb_extplayer", "JDBExtPlayer.dylib")
ICON_URL = "https://raw.githubusercontent.com/SXIE-ai/App-Store/main/icon/javdb-ext.png"
RAW_BASE = "https://raw.githubusercontent.com/SXIE-ai/App-Store/main/ipa/"

UPSTREAM = "bdvajstudio/javdb"
EXT_ID = "com.javdb6.com"
EXT_NAME = "JavDB 外部播放版"
PLAYERS = "lenna / SenPlayer / SenPlayer（下载）/ Alook"

# 帧心跳 hook 与抓直链 hook 依赖的类/方法；上游换插件实现后这些会消失，必须拦下来
REQUIRED_STRINGS = [
    b"FVPDisplayLinkTarget", b"onDisplayLink:", b"AVURLAsset",
    b"initWithURL:options:", b"AVPlayerItem", b"initWithAsset:",
    b"AVPlayer", b"replaceCurrentItemWithPlayerItem:",
]
SCHEMES = ["lenna", "senplayer", "SenPlayer", "Alook"]
LOAD_NAME = b"@executable_path/Frameworks/JDBExtPlayer.dylib"
LC_LOAD_DYLIB, LC_SEGMENT_64, MH_MAGIC_64 = 0x0C, 0x19, 0xFEEDFACF
RUNNER = "Payload/Runner.app/Runner"
INFO = "Payload/Runner.app/Info.plist"
DYLIB_IN_IPA = "Payload/Runner.app/Frameworks/JDBExtPlayer.dylib"


def log(*a):
    print("[extplayer]", *a, flush=True)


def die(msg):
    print("[extplayer] FATAL: " + msg, file=sys.stderr, flush=True)
    sys.exit(1)


def load_json(path):
    with open(path, encoding="utf-8") as f:
        return json.load(f)


def save_json(path, obj):
    with open(path, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, indent=2)
        f.write("\n")


def download(url, dest, expect_size, attempts=4):
    last = None
    for i in range(attempts):
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "App-Store-extplayer-injector"})
            with urllib.request.urlopen(req, timeout=180) as r, open(dest, "wb") as f:
                shutil.copyfileobj(r, f)
            got = os.path.getsize(dest)
            if expect_size and got != expect_size:
                last = RuntimeError("size mismatch: got %d expect %d" % (got, expect_size))
                log("WARN download attempt %d: %s" % (i + 1, last))
                continue
            log("downloaded %s (%d bytes)" % (url, got))
            return
        except Exception as e:
            last = e
            log("WARN download attempt %d failed: %s" % (i + 1, e))
    die("download failed after %d attempts: %s" % (attempts, last))


def find_entry(data, bundle_id):
    return next((a for a in data.get("apps", []) if a.get("bundleIdentifier") == bundle_id), None)


def check_official_ipa(path):
    """下载/提供的官方 IPA 是否仍然适合注入。"""
    if not zipfile.is_zipfile(path):
        die("official IPA is not a zip")
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
        for need in (RUNNER, INFO):
            if need not in names:
                die("official IPA missing " + need)
        runner = z.read(RUNNER)
        info = plistlib.loads(z.read(INFO))
    magic, = struct.unpack_from("<I", runner, 0)
    if magic != MH_MAGIC_64:
        die("Runner is not arm64 Mach-O (magic %08x)" % magic)
    ncmds, sizeofcmds = struct.unpack_from("<II", runner, 16)
    cmd_end = 32 + sizeofcmds
    first_content = len(runner)
    o = 32
    while o < cmd_end:
        cmd, size = struct.unpack_from("<II", runner, o)
        if cmd == LC_SEGMENT_64:
            fileoff, filesize = struct.unpack_from("<QQ", runner, o + 40)
            if filesize > 0 and fileoff > 0:
                first_content = min(first_content, fileoff)
        o += size
    str_len = (len(LOAD_NAME) + 1 + 7) & ~7
    need = 24 + str_len
    if cmd_end + need > first_content:
        die("no Mach-O header slack: end=%d need=%d limit=%d" % (cmd_end, need, first_content))
    if runner[cmd_end:cmd_end + need] != b"\0" * need:
        die("header slack is not zero-filled")
    missing = [s.decode() for s in REQUIRED_STRINGS if s not in runner]
    if missing:
        die("hook targets missing in new Runner (plugin changed?): " + ", ".join(missing))
    bid = info.get("CFBundleIdentifier")
    if bid != EXT_ID:
        die("CFBundleIdentifier changed: %r (expected %s)" % (bid, EXT_ID))
    log("official IPA validated: ncmds=%d sizeofcmds=%d slack=%d/%d bundle=%s hooks=ok" % (
        ncmds, sizeofcmds, need, first_content - cmd_end, bid))
    return info


def inject(runner_bytes):
    data = bytearray(runner_bytes)
    ncmds, sizeofcmds = struct.unpack_from("<II", data, 16)
    cmd_end = 32 + sizeofcmds
    name = LOAD_NAME + b"\0"
    str_len = (len(name) + 7) & ~7
    cmdsize = 24 + str_len
    cmd = bytearray()
    cmd += struct.pack("<II", LC_LOAD_DYLIB, cmdsize)
    cmd += struct.pack("<IIII", 24, 2, 0x00010000, 0x00010000)
    cmd += name
    cmd += b"\0" * (cmdsize - len(cmd))
    data[cmd_end:cmd_end + cmdsize] = cmd
    struct.pack_into("<II", data, 16, ncmds + 1, sizeofcmds + cmdsize)
    return bytes(data)


def build_ipa(src, out, work):
    payload = os.path.join(work, "payload")
    os.makedirs(payload)
    with zipfile.ZipFile(src) as z:
        z.extractall(payload)
    app = os.path.join(payload, "Payload", "Runner.app")

    with open(os.path.join(app, "Runner"), "rb") as f:
        new_runner = inject(f.read())
    with open(os.path.join(app, "Runner"), "wb") as f:
        f.write(new_runner)

    ip = os.path.join(app, "Info.plist")
    with open(ip, "rb") as f:
        info = plistlib.load(f)
    schemes = info.get("LSApplicationQueriesSchemes") or []
    for s in SCHEMES:
        if s not in schemes:
            schemes.append(s)
    info["LSApplicationQueriesSchemes"] = schemes
    with open(ip, "wb") as f:
        plistlib.dump(info, f)

    shutil.copyfile(DYLIB, os.path.join(app, "Frameworks", "JDBExtPlayer.dylib"))

    # 按原条目顺序/权限重打包（IPA 内无符号链接）
    with zipfile.ZipFile(src) as zin, zipfile.ZipFile(out, "w", zipfile.ZIP_DEFLATED) as zout:
        written = set()
        for zi in zin.infolist():
            nm = zi.filename
            if nm.endswith("/"):
                n = zipfile.ZipInfo(nm, date_time=zi.date_time)
                n.external_attr = ((0o40755 & 0xFFFF) << 16) | 0x10
                n.create_system = 3
                zout.writestr(n, b"")
                written.add(nm)
                continue
            local = os.path.join(payload, nm)
            mode = (zi.external_attr >> 16) & 0o7777 or 0o644
            zi2 = zipfile.ZipInfo(nm, date_time=(2026, 12, 24, 8, 0, 0))
            zi2.external_attr = (mode & 0xFFFF) << 16
            zi2.compress_type = zipfile.ZIP_DEFLATED
            zi2.create_system = 3
            with open(local, "rb") as f:
                zout.writestr(zi2, f.read())
            written.add(nm)
        zi3 = zipfile.ZipInfo(DYLIB_IN_IPA, date_time=(2026, 12, 24, 8, 0, 0))
        zi3.external_attr = (0o755 & 0xFFFF) << 16
        zi3.compress_type = zipfile.ZIP_DEFLATED
        zi3.create_system = 3
        with open(DYLIB, "rb") as f:
            zout.writestr(zi3, f.read())
        written.add(DYLIB_IN_IPA)
    log("repacked %s (%d bytes, %d entries)" % (os.path.basename(out), os.path.getsize(out), len(written)))


def check_output_ipa(path):
    with zipfile.ZipFile(path) as z:
        names = set(z.namelist())
        if DYLIB_IN_IPA not in names:
            die("output IPA missing injected dylib")
        if z.read(DYLIB_IN_IPA) != open(DYLIB, "rb").read():
            die("injected dylib content mismatch")
        runner = z.read(RUNNER)
        info = plistlib.loads(z.read(INFO))
    ncmds, sc = struct.unpack_from("<II", runner, 16)
    o, found = 32, False
    while o < 32 + sc:
        cmd, size = struct.unpack_from("<II", runner, o)
        if cmd == LC_LOAD_DYLIB:
            off, = struct.unpack_from("<I", runner, o + 8)
            if runner[o + off:o + size].split(b"\0")[0] == LOAD_NAME:
                found = True
        o += size
    if not found:
        die("output Runner missing LC_LOAD_DYLIB")
    if info.get("CFBundleIdentifier") != EXT_ID:
        die("output Info.plist bundle id changed")
    for s in SCHEMES:
        if s not in (info.get("LSApplicationQueriesSchemes") or []):
            die("output plist missing scheme " + s)
    log("output IPA validated: ncmds=%d sizeofcmds=%d schemes=%s" % (
        ncmds, sc, ",".join(info["LSApplicationQueriesSchemes"])))


def description(ver):
    return ("基于官方 JavDB v%s IPA 重打包：注入 JDBExtPlayer.dylib，视频详情页出现「•••」悬浮入口"
            "（可拖动、位置会记住），一键把当前播放直链交给 %s，也可只复制直链。"
            "面板与按钮为液态玻璃材质，白天浅色、夜间深色自动切换。"
            "••• 只在视频详情页显示；切换影片会等待新直链，避免交出过期地址。"
            "已补 LSApplicationQueriesSchemes。Bundle ID 与原版一致（%s），安装会替换原版；"
            "IPA 未签名，需用 SideStore / SideKite / LiveContainer 重签安装。"
            "此条目由 workflow 在上游发新版时自动重新注入。") % (ver, PLAYERS, EXT_ID)


def upstream_latest():
    """Latest upstream release's IPA, straight from the GitHub API.

    Deliberately independent of the Apps.json official entry, so the source can
    list only the repacked extplayer build. Returns None when upstream is
    unavailable, in which case the current extplayer entry is left untouched.
    """
    headers = {"User-Agent": "App-Store-extplayer-injector",
               "Accept": "application/vnd.github+json"}
    tok = os.environ.get("GITHUB_TOKEN")
    if tok:
        headers["Authorization"] = "Bearer " + tok
    try:
        req = urllib.request.Request(
            "https://api.github.com/repos/%s/releases?per_page=30" % UPSTREAM,
            headers=headers)
        with urllib.request.urlopen(req, timeout=45) as r:
            releases = json.load(r)
    except Exception as e:
        log("WARN upstream releases unavailable: %s" % e)
        return None
    releases.sort(key=lambda r: r.get("published_at") or r.get("created_at") or "",
                  reverse=True)
    for rel in releases:
        if rel.get("draft"):
            continue
        for asset in rel.get("assets", []):
            if not asset.get("name", "").lower().endswith(".ipa"):
                continue
            return {"version": (rel.get("tag_name") or "").lstrip("v"),
                    "date": rel.get("published_at") or rel.get("created_at"),
                    "downloadURL": asset.get("browser_download_url"),
                    "size": asset.get("size")}
    log("WARN no .ipa asset in upstream releases")
    return None


def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--source-ipa", help="本地官方 IPA，跳过下载（仅用于验证）")
    args = ap.parse_args()

    if not os.path.isfile(DYLIB):
        die("prebuilt dylib missing: " + DYLIB)
    data = load_json(APPS_JSON)
    ext = find_entry(data, EXT_ID)
    if not ext:
        die("Apps.json missing extplayer entry")
    ov = upstream_latest()
    if ov is None:
        log("upstream unavailable, keep current extplayer entry")
        return
    ver = ov.get("version")
    if not ver or not ov.get("downloadURL"):
        log("upstream release has no usable version/url, keep current extplayer entry")
        return
    cur = (ext.get("versions") or [{}])[0].get("version")
    out_name = "JavDB-extplayer-%s.ipa" % ver
    out_path = os.path.join(IPA_DIR, out_name)
    log("upstream latest=%s extplayer current=%s target=%s" % (ver, cur, out_name))
    if cur == ver and os.path.isfile(out_path) and os.path.getsize(out_path) == (ext["versions"][0].get("size") or -1):
        # 版本与 size 都对上，还要确认包里的 dylib 就是当前预编译那份（dylib 升级但版本号没变时需重建）
        try:
            with zipfile.ZipFile(out_path) as z:
                embedded = z.read("Payload/Runner.app/Frameworks/JDBExtPlayer.dylib")
            with open(DYLIB, "rb") as f:
                want = f.read()
        except Exception as e:
            embedded = b""
            want = b"?"
            log("dylib check failed (%s), rebuild" % e)
        if embedded == want:
            log("up to date, nothing to do")
            return
        log("embedded dylib differs from repo dylib, rebuilding")
    elif cur == ver and os.path.isfile(out_path):
        log("ipa exists but size mismatch in manifest, rebuilding")

    work = tempfile.mkdtemp(prefix="extinject-")
    try:
        if args.source_ipa:
            src = args.source_ipa
            log("using local source %s" % src)
        else:
            src = os.path.join(work, "official.ipa")
            download(ov["downloadURL"], src, ov.get("size"))
        check_official_ipa(src)

        tmp_out = os.path.join(work, out_name)
        build_ipa(src, tmp_out, work)
        check_output_ipa(tmp_out)

        # 全部校验通过，才落地：先移动 IPA，再改 Apps.json，最后删旧 IPA
        os.makedirs(IPA_DIR, exist_ok=True)
        shutil.move(tmp_out, out_path)
        size = os.path.getsize(out_path)
        desc = description(ver)
        ext["subtitle"] = "官方 v%s + 外部播放器跳转按钮（自动注入）" % ver
        ext["localizedDescription"] = desc
        ext["iconURL"] = ICON_URL
        ext["versions"] = [{
            "version": ver,
            "date": ov.get("date"),
            "downloadURL": RAW_BASE + out_name,
            "size": size,
            "localizedDescription": desc,
        }]
        save_json(APPS_JSON, data)
        for f in os.listdir(IPA_DIR):
            if f.startswith("JavDB-extplayer-") and f.endswith(".ipa") and f != out_name:
                os.remove(os.path.join(IPA_DIR, f))
                log("removed old ipa " + f)
        log("DONE: %s version=%s size=%d" % (out_name, ver, size))
    finally:
        shutil.rmtree(work, ignore_errors=True)


if __name__ == "__main__":
    main()
