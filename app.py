# -*- coding: utf-8 -*-
"""
单机游戏管家 — 本地游戏启动台
纯 Python 标准库实现，不依赖任何第三方包。

用法:
    pythonw app.py --open     # 启动服务并打开浏览器（推荐）
    python  app.py            # 仅启动服务，手动访问 http://127.0.0.1:8765

功能:
    - 游戏库：一键启动 / 启动方案 / 带修改器启动 / 结束运行 / 打开目录
    - 启动方案：每个游戏可保存多套启动配置（修改器、参数、管理员、延迟）
    - 存档保护：手动/退出/迁移前自动备份存档，支持一键恢复与恢复前快照
    - 自动扫描：扫描各盘与 Steam 库，自动发现新游戏和修改器
    - Steam 信息：自动匹配官方中文名、封面、开发商、发行日期（steamcmd API + 本地应用清单 + Bing）
    - 游玩时长：后台自动统计每款游戏的累计游玩时间
    - 游戏迁移：把整个游戏文件夹搬到其他盘，带进度、大小+关键指纹校验、撤销迁移
    - 自定义封面：上传自己的图片作为封面，可一键恢复默认
"""
import base64
import copy
import ctypes
import ctypes.wintypes as wt
import hashlib
import hmac
import html as html_lib
import io
import json
import os
import re
import secrets
import shutil
import socket
import struct
import subprocess
import sys
import threading
import time
import traceback
import urllib.parse
import urllib.error
import urllib.request
import webbrowser
import zipfile
import zlib
from concurrent.futures import ThreadPoolExecutor, as_completed
from datetime import datetime
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
try:
    import winreg
except Exception:
    winreg = None

BASE = Path(__file__).resolve().parent
DATA_FILE = BASE / "games.json"
ICON_DIR = BASE / "icons"
COVER_DIR = BASE / "covers"
INDEX_FILE = BASE / "index.html"
LOG_FILE = BASE / "hub.log"
STEAM_APPS_FILE = BASE / "steam_apps.json"
STEAM_CACHE_FILE = BASE / "steam_cache.json"
MIGRATE_FILE = BASE / "migration_state.json"
MIGRATION_HISTORY_FILE = BASE / "migration_history.json"
SAVE_BACKUP_DIR = BASE / "save_backups"
TRAINER_LIB_DIR = BASE / "trainers_library"
BACKUP_ID_RE = re.compile(r"^[0-9]{8}_[0-9]{6}_[a-z_]+_[0-9a-f]{4}$")
MAX_SAVE_BACKUP_FILES = 20000
MAX_SAVE_BACKUP_BYTES = 3 * 1024 ** 3

TOKEN = secrets.token_urlsafe(18)
IS_WINDOWS = os.name == "nt"
CREATE_NO_WINDOW = 0x08000000 if IS_WINDOWS else 0
DEFAULT_PORT = 8765
UA = (
    "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
    "(KHTML, like Gecko) Chrome/126.0 Safari/537.36"
)
ASSET_BASE = "https://shared.akamai.steamstatic.com/store_item_assets/steam/apps"

PALETTE = [
    ["#60a5fa", "#1e3a8a"],
    ["#f472b6", "#6b21a8"],
    ["#34d399", "#065f46"],
    ["#fbbf24", "#7c2d12"],
    ["#a78bfa", "#312e81"],
    ["#fb7185", "#7f1d1d"],
]

_DATA_LOCK = threading.Lock()


# ----------------------------------------------------------------------------
# 数据读写
# ----------------------------------------------------------------------------
def load_data():
    with _DATA_LOCK:
        if not DATA_FILE.exists():
            return {"games": [], "trainers": []}
        with open(DATA_FILE, "r", encoding="utf-8") as f:
            return json.load(f)


def save_data(data):
    with _DATA_LOCK:
        tmp = DATA_FILE.with_suffix(".json.tmp")
        with open(tmp, "w", encoding="utf-8") as f:
            json.dump(data, f, ensure_ascii=False, indent=2)
        os.replace(tmp, DATA_FILE)


def log(msg):
    try:
        with open(LOG_FILE, "a", encoding="utf-8") as f:
            f.write(f"[{datetime.now():%Y-%m-%d %H:%M:%S}] {msg}\n")
    except Exception:
        pass


# ----------------------------------------------------------------------------
# Windows 进程 / 启动相关
# ----------------------------------------------------------------------------
class PROCESSENTRY32W(ctypes.Structure):
    _fields_ = [
        ("dwSize", wt.DWORD),
        ("cntUsage", wt.DWORD),
        ("th32ProcessID", wt.DWORD),
        ("th32DefaultHeapID", ctypes.POINTER(ctypes.c_ulong)),
        ("th32ModuleID", wt.DWORD),
        ("cntThreads", wt.DWORD),
        ("th32ParentProcessID", wt.DWORD),
        ("pcPriClassBase", ctypes.c_long),
        ("dwFlags", wt.DWORD),
        ("szExeFile", wt.WCHAR * 260),
    ]


def process_names():
    """返回当前所有进程名（小写）集合。"""
    names = set()
    if not IS_WINDOWS:
        return names
    try:
        k32 = ctypes.WinDLL("kernel32", use_last_error=True)
        TH32CS_SNAPPROCESS = 0x00000002
        k32.CreateToolhelp32Snapshot.restype = wt.HANDLE
        k32.CreateToolhelp32Snapshot.argtypes = [wt.DWORD, wt.DWORD]
        k32.Process32FirstW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        k32.Process32NextW.argtypes = [wt.HANDLE, ctypes.POINTER(PROCESSENTRY32W)]
        k32.CloseHandle.argtypes = [wt.HANDLE]

        snap = k32.CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0)
        if snap == wt.HANDLE(-1).value or not snap:
            return names
        entry = PROCESSENTRY32W()
        entry.dwSize = ctypes.sizeof(PROCESSENTRY32W)
        try:
            ok = k32.Process32FirstW(snap, ctypes.byref(entry))
            while ok:
                names.add(entry.szExeFile.lower())
                ok = k32.Process32NextW(snap, ctypes.byref(entry))
        finally:
            k32.CloseHandle(snap)
    except Exception:
        log("process_names error: " + traceback.format_exc())
    return names


_shell32 = ctypes.WinDLL("shell32", use_last_error=True) if IS_WINDOWS else None
if IS_WINDOWS:
    _shell32.ShellExecuteW.restype = wt.HINSTANCE
    _shell32.ShellExecuteW.argtypes = [
        wt.HWND, wt.LPCWSTR, wt.LPCWSTR, wt.LPCWSTR, wt.LPCWSTR, ctypes.c_int,
    ]


def shell_open(path, args="", workdir=None, admin=False):
    """等同于在资源管理器里双击该文件。admin=True 时请求管理员权限。"""
    path = str(path)
    if not os.path.exists(path):
        return False
    cwd = workdir or str(Path(path).parent)
    if IS_WINDOWS:
        params = args if args else None
        verb = "runas" if admin else "open"
        res = _shell32.ShellExecuteW(None, verb, path, params, cwd, 1)
        return int(res or 0) > 32
    subprocess.Popen([path] + (args.split() if args else []), cwd=cwd)
    return True


def game_process_names(game):
    exe = game.get("exe", "")
    names = []
    if exe:
        names.append(os.path.basename(exe).lower())
    for n in game.get("run_names") or []:
        n = str(n).lower()
        if n and n not in names:
            names.append(n)
    return names


def game_running(game, procs):
    return any(n in procs for n in game_process_names(game))


def stop_game_process(game):
    killed = False
    for name in game_process_names(game):
        try:
            subprocess.run(
                ["taskkill", "/F", "/T", "/IM", name],
                capture_output=True,
                creationflags=CREATE_NO_WINDOW,
                timeout=15,
            )
            killed = True
        except Exception:
            log("taskkill error: " + traceback.format_exc())
    return killed


# ----------------------------------------------------------------------------
# 游玩时长统计（后台线程）
# ----------------------------------------------------------------------------
PLAY_TRACK = {}  # gid -> 本次开始运行的时间戳
PLAY_INTERVAL = 8


def playtime_loop():
    last = time.time()
    while True:
        time.sleep(PLAY_INTERVAL)
        now = time.time()
        try:
            data = load_data()
            procs = process_names()
            changed = False
            for g in data.get("games", []):
                gid = g.get("id")
                exe = g.get("exe", "")
                running = bool(exe) and os.path.exists(exe) and game_running(g, procs)
                if running:
                    if gid not in PLAY_TRACK:
                        PLAY_TRACK[gid] = now
                        g["last_played"] = datetime.now().strftime("%Y-%m-%d %H:%M")
                        changed = True
                    delta = now - last
                    if 0 < delta <= 60:
                        g["play_seconds"] = int(g.get("play_seconds") or 0) + int(round(delta))
                        changed = True
                else:
                    started = PLAY_TRACK.pop(gid, None)
                    if started is not None:
                        changed = True
                        # 退出游戏后，如果设置过存档位置且开了自动备份，后台留一份快照
                        if now - started >= 8 and g.get("save_paths") and g.get("save_auto", True):
                            try:
                                threading.Thread(
                                    target=_auto_save_backup_worker, args=(gid,),
                                    daemon=True, name="gamehub-save-auto",
                                ).start()
                            except Exception:
                                log("auto save backup spawn error: " + traceback.format_exc())
            if changed:
                save_data(data)
        except Exception:
            log("playtime_loop error: " + traceback.format_exc())
        last = now


# ----------------------------------------------------------------------------
# 任务中心（扫描 / 批量同步等后台任务）
# ----------------------------------------------------------------------------
_JOBS = {}
_JOBS_LOCK = threading.Lock()


def job_create(kind):
    jid = "j_" + secrets.token_hex(6)
    with _JOBS_LOCK:
        _JOBS[jid] = {
            "id": jid,
            "type": kind,
            "status": "running",
            "started": time.time(),
        }
        if len(_JOBS) > 40:
            for k in sorted(_JOBS, key=lambda x: _JOBS[x].get("started", 0))[:10]:
                _JOBS.pop(k, None)
    return jid


def job_update(jid, **kw):
    with _JOBS_LOCK:
        j = _JOBS.get(jid)
        if j is not None:
            j.update(kw)


def job_get(jid):
    with _JOBS_LOCK:
        j = _JOBS.get(jid)
        return copy.deepcopy(j) if j is not None else None


# ----------------------------------------------------------------------------
# Steam 数据：本地清单、元数据缓存、网络请求
# ----------------------------------------------------------------------------
_STEAM_LOCK = threading.Lock()
_APP_INDEX = None  # {"list": [(appid, norm, name)], "map": {norm: (appid, name)}, "by_id": {appid: name}}
_BING_LOCK = threading.Lock()
_BING_LAST = [0.0]


def http_fetch(url, timeout=12, headers=None):
    hdrs = {"User-Agent": UA, "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8"}
    if headers:
        hdrs.update(headers)
    req = urllib.request.Request(url, headers=hdrs)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read()


def normalize_name(s):
    s = str(s or "").lower()
    s = s.replace("\u2122", "").replace("\u00ae", "").replace("\u00a9", "")
    s = re.sub(r"[^0-9a-z\u4e00-\u9fff]+", "", s)
    return s


def clean_query_name(q):
    s = str(q or "").strip()
    s = re.sub(r"[\[\(【（].{0,48}?[\]\)】）]", " ", s)
    s = re.sub(
        r"(?i)(\b v?\d+(\.\d+){1,3}\b|\bbuild[.\s]*\d+\b|\bfitgirl\b|\brepack\b|\bcodex\b|"
        r"\bgoldberg\b|\bonline[- ]?fix\b|\bpc\b|绿色版|免安装|豪华版|完整版|中文版|官中|学习版)",
        " ",
        s,
    )
    s = re.sub(r"\bK\d{2,5}\b", " ", s)
    s = re.sub(r"\s+", " ", s).strip(" -_·:")
    return s or str(q or "").strip()


def prettify_exe_stem(name):
    stem = str(name or "")
    if stem.lower().endswith(".exe"):
        stem = stem[:-4]
    stem = stem.replace("_", " ")
    stem = re.sub(r"(?<=[a-z])(?=[A-Z])", " ", stem)
    stem = re.sub(r"(?<=[A-Za-z])(?=\d)", " ", stem)
    stem = re.sub(r"\s+", " ", stem).strip()
    return stem


def has_cjk(s):
    return bool(re.search(r"[\u4e00-\u9fff]", str(s or "")))


def steam_index():
    """加载本地 Steam 英文应用清单（懒加载，进程内缓存）。"""
    global _APP_INDEX
    if _APP_INDEX is not None:
        return _APP_INDEX
    with _STEAM_LOCK:
        if _APP_INDEX is not None:
            return _APP_INDEX
        apps = []
        if STEAM_APPS_FILE.exists():
            try:
                raw = json.loads(STEAM_APPS_FILE.read_text(encoding="utf-8"))
                apps = raw.get("apps") or []
            except Exception:
                log("steam_apps.json 读取失败: " + traceback.format_exc())
        lst = []
        mp = {}
        by_id = {}
        for item in apps:
            try:
                appid, name = int(item[0]), str(item[1])
            except Exception:
                continue
            by_id[appid] = name
            n = normalize_name(name)
            if not n:
                continue
            lst.append((appid, n, name))
            if n not in mp:
                mp[n] = (appid, name)
        _APP_INDEX = {"list": lst, "map": mp, "by_id": by_id}
        return _APP_INDEX


def app_index_search(query, limit=8):
    idx = steam_index()
    q = normalize_name(clean_query_name(query))
    if not q:
        return []
    res = {}
    hit = idx["map"].get(q)
    if hit:
        res[hit[0]] = (100, hit[1])
    ql = len(q)
    for appid, n, orig in idx["list"]:
        if appid in res:
            continue
        ln = len(n)
        if ln > 70:
            continue
        score = 0
        if n.startswith(q):
            score = 90 - min(20, ln - ql)
        elif q.startswith(n) and ln >= max(4, ql - 2):
            score = 86 - min(20, ql - ln)
        elif q in n:
            score = 78 - min(20, ln - ql)
        elif ql >= 5 and n in q and ln >= 4:
            score = 70 - min(10, ql - ln)
        if score > 0 and score > res.get(appid, (0, ""))[0]:
            res[appid] = (score, orig)
    ranked = sorted(((s, a, nm) for a, (s, nm) in res.items()), key=lambda x: (-x[0], len(x[2])))
    return [(a, nm, s) for s, a, nm in ranked[:limit]]


def steam_cache_load():
    try:
        if STEAM_CACHE_FILE.is_file():
            return json.loads(STEAM_CACHE_FILE.read_text(encoding="utf-8"))
    except Exception:
        log("steam_cache 读取失败: " + traceback.format_exc())
    return {}


def steam_cache_save(cache):
    try:
        tmp = STEAM_CACHE_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(cache, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        os.replace(tmp, STEAM_CACHE_FILE)
    except Exception:
        log("steam_cache 写入失败: " + traceback.format_exc())


def _fetch_steamcmd_info(appid):
    """通过 api.steamcmd.net 获取 Steam 应用信息（含中文名、封面资源路径、开发商、简介）。"""
    appid = str(int(appid))
    try:
        raw = http_fetch(f"https://api.steamcmd.net/v1/info/{appid}", timeout=15)
        d = json.loads(raw.decode("utf-8"))
        node = (d.get("data") or {}).get(appid)
        if not node or node.get("error"):
            return None
        common = node.get("common") or {}
        ext = node.get("extended") or {}
        name = str(common.get("name") or "").strip()
        zh = str((common.get("name_localized") or {}).get("schinese") or "").strip()
        laf = common.get("library_assets_full") or {}

        def pick(key):
            blk = laf.get(key) or {}
            for variant in ("image2x", "image"):
                imgs = blk.get(variant) or {}
                for lang in ("schinese", "english"):
                    v = imgs.get(lang)
                    if v:
                        return str(v)
            return ""

        header = pick("library_header")
        if not header:
            hi = common.get("header_image") or {}
            header = str(hi.get("schinese") or hi.get("english") or "")
        hero = pick("library_hero")
        capsule = pick("library_capsule")
        if not header:
            header = "header.jpg"
        if not hero:
            hero = "library_hero.jpg"

        def join_names(v):
            if isinstance(v, (list, tuple)):
                return ", ".join(str(x).strip() for x in v if str(x).strip())
            return str(v or "").strip()

        release = ""
        ts = common.get("steam_release_date")
        try:
            if ts:
                release = datetime.fromtimestamp(int(ts)).strftime("%Y-%m-%d")
        except Exception:
            release = ""
        desc = str(ext.get("short_description") or "").strip()
        if len(desc) > 700:
            desc = desc[:700].rstrip() + "…"
        return {
            "appid": int(appid),
            "name": name,
            "zh": zh,
            "developers": join_names(ext.get("developer")),
            "publishers": join_names(ext.get("publisher")),
            "release_date": release,
            "short_description": desc,
            "header": header,
            "hero": hero,
            "capsule": capsule,
            "url": f"https://store.steampowered.com/app/{appid}/",
        }
    except Exception:
        log("steamcmd info error for %s: %s" % (appid, traceback.format_exc().splitlines()[-1]))
        return None


def steam_info(appid, force=False):
    appid_i = int(appid)
    key = str(appid_i)
    now = time.time()
    with _STEAM_LOCK:
        cache = steam_cache_load()
        ent = (cache.get("info") or {}).get(key)
        if ent and not force and now - float(ent.get("ts", 0)) < 14 * 86400:
            return ent.get("info")
    info = _fetch_steamcmd_info(appid_i)
    if info:
        with _STEAM_LOCK:
            cache = steam_cache_load()
            cache.setdefault("info", {})[key] = {"ts": now, "info": info}
            steam_cache_save(cache)
    return info


def _bing_search_html(q, timeout=12):
    with _BING_LOCK:
        wait = 1.1 - (time.time() - _BING_LAST[0])
        if wait > 0:
            time.sleep(wait)
        _BING_LAST[0] = time.time()
    url = "https://cn.bing.com/search?" + urllib.parse.urlencode({"q": q, "setlang": "zh-hans", "cc": "CN"})
    req = urllib.request.Request(url, headers={"User-Agent": UA, "Accept-Language": "zh-CN,zh;q=0.9"})
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return r.read().decode("utf-8", "ignore")


def extract_appid(url):
    m = re.search(r"store\.steampowered\.com/app/(\d+)", str(url or ""))
    return int(m.group(1)) if m else None


def clean_bing_title(t):
    s = html_lib.unescape(re.sub(r"<[^>]+>", "", str(t or ""))).strip()
    s = re.sub(r"^(在\s*Steam\s*上购买|Steam\s*上的|Steam\s*-|Steam의|Steam\s*上|Save\s+\d+%\s+on|购买)\s*", "", s)
    s = re.sub(r"\s*(on Steam|立省\s*\d+%?|Steam.*)$", "", s)
    s = re.sub(r"\s+", " ", s).strip(" -:|·")
    return s


def bing_find_appids(query, limit=3):
    """用 Bing 搜索 store.steampowered.com/app/<appid> 链接，返回 [(appid, title)]。"""
    out = []
    seen = set()

    def collect(h):
        for m in re.finditer(r'<h2[^>]*>\s*<a[^>]*href="([^"]+)"[^>]*>(.*?)</a>', h, re.S):
            href = html_lib.unescape(m.group(1))
            title = html_lib.unescape(re.sub(r"<[^>]+>", "", m.group(2))).strip()
            a = extract_appid(href)
            if not a:
                mm = re.search(r"[?&]u=a1([A-Za-z0-9_\-]+)", href)
                if mm:
                    try:
                        b = mm.group(1) + "=" * (-len(mm.group(1)) % 4)
                        a = extract_appid(base64.urlsafe_b64decode(b).decode("utf-8", "ignore"))
                    except Exception:
                        a = None
            if a and a not in seen:
                seen.add(a)
                out.append((a, title))

    for q in (f'"{query}" site:store.steampowered.com/app', f"{query} steam"):
        try:
            collect(_bing_search_html(q))
        except Exception:
            log("bing search error: " + traceback.format_exc().splitlines()[-1])
        if out:
            break
    return out[:limit]


def find_steam_appid(query):
    """把游戏名变成 Steam AppID：本地英文清单精确/模糊匹配，中文或失败时用 Bing。"""
    q = str(query or "").strip()
    if not q:
        return None
    if q.isdigit():
        return int(q)
    key = "q:" + q.lower()
    now = time.time()
    with _STEAM_LOCK:
        cache = steam_cache_load()
        ent = (cache.get("name_map") or {}).get(key)
        if ent and now - float(ent.get("ts", 0)) < 30 * 86400:
            return ent.get("appid")
    appid = None
    hits = app_index_search(q, limit=3)
    if hits and hits[0][2] >= 84:
        appid = hits[0][0]
    if appid is None:
        cleaned = clean_query_name(q)
        if not has_cjk(cleaned) and len(cleaned) >= 3:
            b = bing_find_appids(cleaned, limit=1)
            if b:
                appid = b[0][0]
        if appid is None and hits and hits[0][2] >= 62:
            appid = hits[0][0]
        if appid is None and (has_cjk(cleaned) or len(cleaned) < 3) and cleaned:
            b = bing_find_appids(cleaned, limit=1)
            if b:
                appid = b[0][0]
    with _STEAM_LOCK:
        cache = steam_cache_load()
        cache.setdefault("name_map", {})[key] = {"ts": now, "appid": appid}
        steam_cache_save(cache)
    return appid


def asset_url(appid, rel):
    if not rel:
        return ""
    rel = str(rel)
    if rel.startswith("http://") or rel.startswith("https://"):
        return rel
    return f"{ASSET_BASE}/{int(appid)}/{rel.lstrip('/')}"


def download_image(url, dest, timeout=25):
    try:
        raw = http_fetch(url, timeout=timeout)
        if len(raw) < 1200 or len(raw) > 15_000_000:
            return False
        if not (
            raw[:2] == b"\xff\xd8"
            or raw[:8] == b"\x89PNG\r\n\x1a\n"
            or (raw[:4] == b"RIFF" and raw[8:12] == b"WEBP")
        ):
            return False
        dest = Path(dest)
        dest.parent.mkdir(parents=True, exist_ok=True)
        tmp = dest.with_suffix(dest.suffix + ".tmp")
        tmp.write_bytes(raw)
        os.replace(tmp, dest)
        return True
    except Exception:
        log("download_image failed: %s | %s" % (url[:140], traceback.format_exc().splitlines()[-1]))
        return False


def sync_game_steam(game, force=False, rename=False, allow_lookup=True):
    """给单条游戏记录补齐 Steam AppID、中文元数据、封面与详情横幅。返回 (ok, message)。"""
    gid = game.get("id")
    if not gid:
        return False, "缺少游戏 id"
    info = None
    aid = game.get("steam_appid")
    if aid:
        try:
            info = steam_info(int(aid), force=force)
        except Exception:
            info = None
    if info is None and allow_lookup:
        queries = []
        for q in (game.get("name"), prettify_exe_stem(os.path.basename(game.get("exe", "")))):
            q = str(q or "").strip()
            if q and q not in queries:
                queries.append(q)
        for q in queries:
            a = find_steam_appid(q)
            if a:
                info = steam_info(a, force=force)
                if info:
                    aid = a
                    break
    if not info:
        try:
            ext_ok, ext_msg = auto_external_fallback(game)
            if ext_ok:
                return True, ext_msg
        except Exception:
            log("auto_external_fallback error: " + traceback.format_exc().splitlines()[-1])
        try:
            src_ok, src_msg = auto_123zyk_fallback(game)
            if src_ok:
                return True, src_msg
        except Exception:
            log("auto_123zyk_fallback error: " + traceback.format_exc().splitlines()[-1])
        return False, "没有找到对应的 Steam 商店条目"
    try:
        aid = int(aid or info.get("appid"))
    except Exception:
        return False, "Steam AppID 无效"
    game["steam_appid"] = aid
    game["steam"] = {
        "name": info.get("name", ""),
        "zh": info.get("zh", ""),
        "developers": info.get("developers", ""),
        "publishers": info.get("publishers", ""),
        "release_date": info.get("release_date", ""),
        "short_description": info.get("short_description", ""),
        "url": info.get("url", f"https://store.steampowered.com/app/{aid}/"),
        "source": "Steam",
    }
    if rename and info.get("zh"):
        game["name"] = info["zh"]
    COVER_DIR.mkdir(parents=True, exist_ok=True)
    cover_path = COVER_DIR / f"{gid}.jpg"
    hero_path = COVER_DIR / f"{gid}_hero.jpg"
    now_ts = int(time.time())
    custom = game.get("cover_custom") or ""
    if custom and not (BASE / custom).is_file():
        custom = ""
        game["cover_custom"] = ""

    # 卡片横幅：优先 2x 中文 library_header，其次 header，再退回通用文件名
    if force or not cover_path.is_file():
        cover_ok = False
        for rel in (info.get("header"), "header.jpg"):
            if rel and download_image(asset_url(aid, rel), cover_path):
                cover_ok = True
                break
        if cover_ok:
            if custom:
                game["cover"] = custom
            else:
                game["cover"] = f"covers/{gid}.jpg"
                game["cover_ts"] = now_ts

    # 详情页大图：library_hero（用户自定义封面后不强覆盖）
    if force or not hero_path.is_file() or not game.get("hero"):
        hero_ok = False
        for rel in (info.get("hero"), "library_hero.jpg"):
            if rel and download_image(asset_url(aid, rel), hero_path):
                hero_ok = True
                break
        if hero_ok:
            if not custom and not game.get("hero_custom"):
                game["hero"] = f"covers/{gid}_hero.jpg"
                game["hero_ts"] = now_ts

    if custom:
        if not game.get("cover_source"):
            game["cover_source"] = "custom"
    else:
        game["cover_source"] = "steam"
    game["steam_synced_at"] = now_ts
    return True, ""


def steam_search(query):
    """搜索 Steam 候选条目，返回 [{appid, name, en, source}]。"""
    q = str(query or "").strip()
    out = []
    seen = set()

    def cached_info(appid):
        with _STEAM_LOCK:
            cache = steam_cache_load()
            return ((cache.get("info") or {}).get(str(appid)) or {}).get("info") or {}

    def add(appid, name, source):
        if appid in seen:
            return
        seen.add(appid)
        inf = cached_info(appid)
        zh = inf.get("zh") or ""
        display = zh or name or inf.get("name") or f"AppID {appid}"
        out.append({"appid": appid, "name": display, "en": inf.get("name") or (name if name != display else ""), "source": source})

    if q.isdigit():
        info = steam_info(int(q))
        if info:
            add(int(q), info.get("name") or "", "AppID")
        return out
    cleaned = clean_query_name(q) or q
    for appid, nm, _score in app_index_search(cleaned, limit=6):
        add(appid, nm, "steam")
    if has_cjk(cleaned) or len(out) < 2:
        for appid, title in bing_find_appids(cleaned, limit=4):
            add(appid, clean_bing_title(title), "bing")
    # 用 steamcmd 补全中文名（并行，最多 6 个）
    out = out[:8]
    if out:
        try:
            with ThreadPoolExecutor(max_workers=min(4, len(out))) as ex:
                futs = {ex.submit(steam_info, it["appid"]): it for it in out}
                for fut in as_completed(futs, timeout=20):
                    it = futs[fut]
                    try:
                        info = fut.result()
                    except Exception:
                        info = None
                    if info and info.get("zh"):
                        it["name"] = info["zh"]
                        it["en"] = info.get("name") or it.get("en") or ""
        except Exception:
            log("steam_search enrich partial: " + traceback.format_exc().splitlines()[-1])
    return out


# ----------------------------------------------------------------------------
# 多源封面与元数据（Steam 优先；SteamGridDB / IGDB 可选回退）
# ----------------------------------------------------------------------------
_IGDB_TOKEN = {"key": "", "token": "", "exp": 0.0}
_META_SETTING_KEYS = ("steamgriddb_api_key", "igdb_client_id", "igdb_client_secret")
_ALLOWED_IMAGE_HOSTS = ("steamgriddb.com", "igdb.com", "twitch.tv")


def _http_json(url, data=None, headers=None, method=None, timeout=15):
    hdrs = {"User-Agent": UA, "Accept": "application/json"}
    if headers:
        hdrs.update(headers)
    if isinstance(data, (dict, list)):
        data = json.dumps(data).encode("utf-8")
        hdrs.setdefault("Content-Type", "application/json")
    elif isinstance(data, str):
        data = data.encode("utf-8")
    req = urllib.request.Request(url, data=data, headers=hdrs, method=method)
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
    if not raw:
        return None
    return json.loads(raw.decode("utf-8", "ignore"))


def get_metadata_settings(data=None):
    if data is None:
        data = load_data()
    s = data.get("settings") if isinstance(data.get("settings"), dict) else {}
    return {k: str(s.get(k) or "").strip() for k in _META_SETTING_KEYS}


def metadata_public(data=None):
    cfg = get_metadata_settings(data)
    key = cfg["steamgriddb_api_key"]
    if len(key) > 8:
        hint = key[:4] + "…" + key[-4:]
    elif key:
        hint = "已保存"
    else:
        hint = ""
    return {
        "sgdb_configured": bool(key),
        "sgdb_key_hint": hint,
        "igdb_configured": bool(cfg["igdb_client_id"] and cfg["igdb_client_secret"]),
        "igdb_client_id": cfg["igdb_client_id"],
        "igdb_secret_set": bool(cfg["igdb_client_secret"]),
    }


def _ext_url(url):
    url = str(url or "").strip()
    if url.startswith("//"):
        url = "https:" + url
    p = urllib.parse.urlparse(url)
    if p.scheme not in ("http", "https"):
        return ""
    host = (p.hostname or "").lower()
    if not any(host == h or host.endswith("." + h) for h in _ALLOWED_IMAGE_HOSTS):
        return ""
    return url


def sgdb_search(term, limit=4, cfg=None):
    cfg = cfg or get_metadata_settings()
    key = cfg.get("steamgriddb_api_key") or ""
    term = clean_query_name(term) or str(term or "").strip()
    if not key or not term:
        return []
    headers = {"Authorization": "Bearer " + key}
    q = urllib.parse.quote(term)
    raw = _http_json("https://www.steamgriddb.com/api/v2/search/autocomplete/" + q, headers=headers, timeout=12)
    items = raw.get("data") if isinstance(raw, dict) else None
    if not isinstance(items, list):
        return []

    def one(it):
        gid = it.get("id")
        name = str(it.get("name") or "").strip()
        if not gid:
            return None
        grids = []
        for ep in (
            f"https://www.steamgriddb.com/api/v2/grids/game/{gid}?dimensions=920x430,460x215",
            f"https://www.steamgriddb.com/api/v2/grids/game/{gid}",
        ):
            try:
                gd = _http_json(ep, headers=headers, timeout=10)
            except Exception:
                gd = None
            if isinstance(gd, dict) and isinstance(gd.get("data"), list) and gd["data"]:
                grids = gd["data"]
                break
        if not grids:
            return None
        g0 = grids[0] or {}
        cover = _ext_url(g0.get("url"))
        thumb = _ext_url(g0.get("thumb")) or cover
        if not cover:
            return None
        return {
            "source": "steamgriddb",
            "source_label": "SteamGridDB",
            "id": f"sgdb:{gid}:{g0.get('id', '')}",
            "sgdb_game_id": gid,
            "name": name or term,
            "en": name,
            "cover_url": cover,
            "thumb_url": thumb,
            "hero_url": cover,
            "summary": "",
            "developers": "",
            "publishers": "",
            "year": "",
            "genres": "",
        }

    picked = [it for it in items[: max(1, min(int(limit), 5))] if isinstance(it, dict)]
    if not picked:
        return []
    out = []
    try:
        with ThreadPoolExecutor(max_workers=min(4, len(picked))) as ex:
            futs = [ex.submit(one, it) for it in picked]
            for fut in futs:
                try:
                    cand = fut.result()
                except Exception:
                    cand = None
                if cand:
                    out.append(cand)
    except Exception:
        log("sgdb_search partial: " + traceback.format_exc().splitlines()[-1])
    return out


def _igdb_access_token(cid, secret):
    now = time.time()
    cache_key = cid + "|" + secret
    with _STEAM_LOCK:
        if _IGDB_TOKEN["key"] == cache_key and _IGDB_TOKEN["token"] and _IGDB_TOKEN["exp"] > now + 60:
            return _IGDB_TOKEN["token"]
    body = urllib.parse.urlencode({
        "client_id": cid, "client_secret": secret, "grant_type": "client_credentials",
    }).encode("utf-8")
    raw = _http_json(
        "https://id.twitch.tv/oauth2/token",
        data=body,
        headers={"Content-Type": "application/x-www-form-urlencoded"},
        timeout=12,
    )
    token = raw.get("access_token") if isinstance(raw, dict) else ""
    if not token:
        return ""
    exp = now + int(raw.get("expires_in") or 3600)
    with _STEAM_LOCK:
        _IGDB_TOKEN.update({"key": cache_key, "token": token, "exp": exp})
    return token


def igdb_search(term, limit=5, cfg=None):
    cfg = cfg or get_metadata_settings()
    cid = cfg.get("igdb_client_id") or ""
    secret = cfg.get("igdb_client_secret") or ""
    term = clean_query_name(term) or str(term or "").strip()
    if not cid or not secret or not term:
        return []
    token = _igdb_access_token(cid, secret)
    if not token:
        return []
    safe_q = term.replace("\\", " ").replace('"', " ").strip()
    body = (
        f'search "{safe_q}"; '
        "fields name,summary,first_release_date,developers.name,publishers.name,genres.name,cover.url,artworks.url; "
        f"limit {max(1, min(int(limit), 8))};"
    )
    raw = _http_json(
        "https://api.igdb.com/v4/games",
        data=body,
        headers={"Client-ID": cid, "Authorization": "Bearer " + token, "Accept": "application/json"},
        timeout=15,
    )
    if not isinstance(raw, list):
        return []
    out = []
    for it in raw:
        if not isinstance(it, dict) or not it.get("name"):
            continue
        cover = ((it.get("cover") or {}).get("url") or "").replace("/t_thumb/", "/t_cover_big/")
        cover_url = _ext_url(cover)
        hero_url = ""
        for art in it.get("artworks") or []:
            au = ((art or {}).get("url") or "").replace("/t_thumb/", "/t_1080p/")
            hero_url = _ext_url(au)
            if hero_url:
                break
        main_img = hero_url or cover_url
        if not main_img:
            continue
        year = ""
        ts = it.get("first_release_date")
        if isinstance(ts, (int, float)) and ts > 0:
            try:
                year = str(datetime.fromtimestamp(ts).year)
            except Exception:
                year = ""
        devs = [str(d.get("name")) for d in (it.get("developers") or []) if isinstance(d, dict) and d.get("name")]
        pubs = [str(p.get("name")) for p in (it.get("publishers") or []) if isinstance(p, dict) and p.get("name")]
        genres = [str(g.get("name")) for g in (it.get("genres") or []) if isinstance(g, dict) and g.get("name")]
        out.append({
            "source": "igdb",
            "source_label": "IGDB",
            "id": f"igdb:{it.get('id', '')}",
            "name": str(it.get("name") or "").strip(),
            "en": str(it.get("name") or "").strip(),
            "cover_url": main_img,
            "thumb_url": cover_url or main_img,
            "hero_url": hero_url or main_img,
            "summary": str(it.get("summary") or "").strip(),
            "developers": " / ".join(devs),
            "publishers": " / ".join(pubs),
            "year": year,
            "genres": " / ".join(genres),
        })
    return out


def metadata_search(query, data=None, include_steam=True):
    cfg = get_metadata_settings(data)
    q = str(query or "").strip()
    if not q:
        return [], []
    jobs = {}
    if include_steam:
        jobs["steam"] = lambda: [
            dict(r, source="steam", source_label="Steam")
            for r in steam_search(q)
        ]
    if cfg["steamgriddb_api_key"]:
        jobs["steamgriddb"] = lambda: sgdb_search(q, limit=4, cfg=cfg)
    if cfg["igdb_client_id"] and cfg["igdb_client_secret"]:
        jobs["igdb"] = lambda: igdb_search(q, limit=5, cfg=cfg)
    found = {}
    errors = []
    if jobs:
        with ThreadPoolExecutor(max_workers=len(jobs)) as ex:
            futs = {ex.submit(fn): k for k, fn in jobs.items()}
            for fut in as_completed(futs):
                k = futs[fut]
                try:
                    found[k] = fut.result() or []
                except Exception as e:
                    found[k] = []
                    if k != "steam":
                        errors.append(f"{k}：{str(e)[:80]}")
    results = []
    for key in ("steam", "steamgriddb", "igdb"):
        results.extend(found.get(key) or [])
    return results[:18], errors


def _remove_custom_covers(gid):
    removed = []
    for p in COVER_DIR.glob(f"{gid}_custom.*"):
        try:
            os.remove(p)
            removed.append(p.name)
        except Exception:
            pass
    return removed


def apply_external_candidate(game, cand):
    source = str(cand.get("source") or "").lower()
    if source not in ("steamgriddb", "igdb"):
        return False, "未知的封面来源"
    cover_url = _ext_url(cand.get("cover_url") or cand.get("hero_url"))
    if not cover_url:
        return False, "候选没有可用的封面图片"
    gid = game.get("id")
    if not gid:
        return False, "缺少游戏 ID"
    try:
        raw = http_fetch(cover_url, timeout=25, headers={"Accept": "image/avif,image/webp,image/apng,image/*,*/*;q=0.8"})
    except Exception as e:
        return False, "封面下载失败：" + str(e)[:80]
    if not raw or len(raw) < 1200:
        return False, "封面图片无效或太小"
    if len(raw) > 15 * 1024 * 1024:
        return False, "封面图片超过 15MB"
    if raw[:3] == b"\xff\xd8\xff":
        ext = "jpg"
    elif raw[:8] == b"\x89PNG\r\n\x1a\n":
        ext = "png"
    elif raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
        ext = "webp"
    else:
        return False, "封面图片格式不支持（需要 JPG / PNG / WebP）"
    COVER_DIR.mkdir(parents=True, exist_ok=True)
    _remove_custom_covers(gid)
    dest = COVER_DIR / f"{gid}_custom.{ext}"
    tmp = COVER_DIR / f"{gid}_custom.tmp"
    try:
        with open(tmp, "wb") as f:
            f.write(raw)
        os.replace(tmp, dest)
    except Exception as e:
        try:
            os.remove(tmp)
        except Exception:
            pass
        return False, "保存封面失败：" + str(e)[:80]
    now = int(time.time())
    rel = f"covers/{dest.name}"
    game["cover_custom"] = rel
    game["cover"] = rel
    game["cover_ts"] = now
    game["hero"] = rel
    game["hero_custom"] = True
    game["hero_ts"] = now
    game["cover_source"] = source
    game["steam_synced_at"] = now
    meta = game.get("steam") if isinstance(game.get("steam"), dict) else {}
    if source == "igdb":
        meta.update({
            "name": str(cand.get("en") or cand.get("name") or meta.get("name") or ""),
            "zh": str(cand.get("name") or meta.get("zh") or ""),
            "developers": str(cand.get("developers") or meta.get("developers") or ""),
            "publishers": str(cand.get("publishers") or meta.get("publishers") or ""),
            "release_date": str(cand.get("year") or meta.get("release_date") or ""),
            "short_description": str(cand.get("summary") or meta.get("short_description") or ""),
            "source": "IGDB",
        })
        meta.setdefault("url", "")
        game["steam"] = meta
    elif not meta:
        game["steam"] = {
            "name": str(cand.get("en") or ""),
            "zh": str(cand.get("name") or ""),
            "developers": "",
            "publishers": "",
            "release_date": str(cand.get("year") or ""),
            "short_description": "",
            "url": "",
            "source": "SteamGridDB",
        }
    return True, ""


def auto_external_fallback(game):
    cfg = get_metadata_settings()
    if not cfg["steamgriddb_api_key"] and not (cfg["igdb_client_id"] and cfg["igdb_client_secret"]):
        return False, ""
    if game.get("cover_custom") and (BASE / str(game.get("cover_custom") or "")).is_file():
        return False, ""
    queries = []
    for q in (game.get("name"), clean_query_name(game.get("name") or ""), prettify_exe_stem(Path(str(game.get("exe") or "")).stem)):
        q = str(q or "").strip()
        if q and q not in queries:
            queries.append(q)
    for q in queries[:2]:
        cands = []
        if cfg["steamgriddb_api_key"]:
            try:
                cands = sgdb_search(q, limit=1, cfg=cfg)
            except Exception:
                cands = []
        if not cands and cfg["igdb_client_id"] and cfg["igdb_client_secret"]:
            try:
                cands = igdb_search(q, limit=1, cfg=cfg)
            except Exception:
                cands = []
        if cands:
            ok, _err = apply_external_candidate(game, cands[0])
            if ok:
                label = "SteamGridDB" if cands[0].get("source") == "steamgriddb" else "IGDB"
                return True, f"Steam 没找到，已从 {label} 获取封面"
    return False, ""


# ----------------------------------------------------------------------------
# ffeus 资源库联动（WordPress 公开接口：搜索、资料、封面、更新检查）
# ----------------------------------------------------------------------------
SOURCE_123ZYK_BASE = "https://www.123zyk.com"
SOURCE_123ZYK_API = SOURCE_123ZYK_BASE + "/wp-json/wp/v2/posts"
SOURCE_123ZYK_HELP = SOURCE_123ZYK_BASE + "/8957"
SOURCE_123ZYK_RUNTIME = "https://123zyk.com/41/"
_123ZYK_PAN_HINTS = (
    "123zyk.com", "quark.cn", "pan.baidu.com", "aliyundrive.com", "alipan.com",
    "pan.xunlei.com", "xunlei.com", "lanzou", "123pan.com", "123684.com",
    "cloud.189.cn", "115.com", "caiyun.139.com", "pan.uc.cn",
)


def _123zyk_post_id(value):
    """把 4038 / https://www.123zyk.com/4038 / ?p=4038 统一解析成文章 ID。"""
    if isinstance(value, int):
        return value if 0 < value < 10_000_000 else None
    s = str(value or "").strip()
    if not s:
        return None
    if s.isdigit():
        n = int(s)
        return n if 0 < n < 10_000_000 else None
    m = re.search(r"123zyk\.com/(?:archives/)?(\d+)", s, re.I)
    if not m:
        m = re.search(r"[?&]p=(\d+)", s)
    if m:
        n = int(m.group(1))
        return n if 0 < n < 10_000_000 else None
    return None


def _is_pan_url(url):
    try:
        host = (urllib.parse.urlparse(str(url or "")).hostname or "").lower()
    except Exception:
        return False
    if not host:
        return False
    return any(host == h or host.endswith("." + h) for h in _123ZYK_PAN_HINTS)


def _123zyk_api(url, timeout=15):
    req = urllib.request.Request(url, headers={
        "User-Agent": UA,
        "Accept": "application/json,text/plain,*/*",
        "Accept-Language": "zh-CN,zh;q=0.9,en;q=0.8",
        "Referer": SOURCE_123ZYK_BASE + "/",
    })
    with urllib.request.urlopen(req, timeout=timeout) as r:
        raw = r.read()
    return json.loads(raw.decode("utf-8", "ignore"))


def _strip_html_text(fragment):
    s = re.sub(r"(?is)<(script|style)[^>]*>.*?</\1>", " ", str(fragment or ""))
    s = re.sub(r"(?i)<br\s*/?>", "\n", s)
    s = re.sub(r"(?i)</(p|div|li|h[1-6]|tr|section)>", "\n", s)
    s = re.sub(r"<[^>]+>", " ", s)
    s = html_lib.unescape(s).replace("\xa0", " ").replace("\u3000", " ")
    lines = [re.sub(r"[ \t]+", " ", ln).strip() for ln in s.splitlines()]
    return "\n".join(ln for ln in lines if ln)


def _123zyk_title_parts(title):
    t = re.sub(r"\s+", " ", html_lib.unescape(re.sub(r"<[^>]+>", "", str(title or "")))).strip()
    parts = [p.strip() for p in re.split(r"\s*[/／]\s*", t) if p.strip()]
    zh = next((p for p in parts if has_cjk(p)), "")
    en = next((p for p in parts if (not has_cjk(p)) and re.search(r"[A-Za-z]", p)), "")
    if not zh:
        zh = parts[0] if parts else t
    if not en and len(parts) > 1:
        en = " ".join(p for p in parts if p != zh)[:160]
    return t, zh[:120], en[:160]


def _parse_123zyk_version(text):
    lines = [ln.strip() for ln in str(text or "").splitlines() if ln.strip()]
    line = ""
    for i, ln in enumerate(lines):
        if ln in ("版本介绍", "版本介绍：", "版本介绍:"):
            if i + 1 < len(lines) and "|" in lines[i + 1]:
                line = lines[i + 1]
                break
        if "|" in ln and "容量" in ln and re.search(r"\d+(?:\.\d+)?\s*(?:GB|G|MB)", ln, re.I):
            line = ln
            break
        if re.search(r"^v?\d+[\w.\-]*\s*[|｜]\s*容量", ln, re.I):
            line = ln
            break
    line = re.sub(r"^版本介绍\s*[:：]?\s*", "", line).strip(" ｜|")
    version = "v"
    if not line:
        return {"version": "", "version_line": "", "size": "", "size_gb": None,
                "language": "", "has_trainer": False, "version_notes": []}
    line = line[:240]
    tokens = [x.strip() for x in re.split(r"[|｜]", line) if x.strip()]
    mver = re.search(r"\b(v\d[\w.\-]*|ver(?:sion)?\.?\s*\d[\w.\-]*|build\.?\s*\d[\w.\-]*|\d{4}\.\d{1,2}\.\d{1,2})\b", line, re.I)
    version = mver.group(1).strip() if mver else (tokens[0] if tokens and re.match(r"^[vV]?\d", tokens[0]) and len(tokens) > 1 else "")
    msize = re.search(r"容量\s*[:：]?\s*(\d+(?:\.\d+)?)\s*(GB|G|MB)", line, re.I)
    size = ""
    size_gb = None
    if msize:
        val = float(msize.group(1))
        unit = msize.group(2).upper()
        size = f"{val:g}{'MB' if unit == 'MB' else 'GB'}"
        size_gb = round(val / 1024.0 if unit == "MB" else val, 2)
    language = ""
    for tok in tokens:
        if any(k in tok for k in ("中文", "语言", "英文", "英语")):
            language = tok[:40]
            break
    has_trainer = "修改器" in line
    skip_tokens = {t for t in tokens if t == version or t == language or "容量" in t}
    notes = [t[:60] for t in tokens if t not in skip_tokens][:8]
    return {
        "version": version[:48],
        "version_line": line,
        "size": size,
        "size_gb": size_gb,
        "language": language,
        "has_trainer": has_trainer,
        "version_notes": notes,
    }


def _parse_123zyk_post(post):
    pid = int(post.get("id") or 0)
    raw_html = ((post.get("content") or {}).get("rendered") if isinstance(post.get("content"), dict) else post.get("content")) or ""
    raw_title = ((post.get("title") or {}).get("rendered") if isinstance(post.get("title"), dict) else post.get("title")) or ""
    title, name_zh, name_en = _123zyk_title_parts(raw_title)
    text = _strip_html_text(raw_html)
    # 简介：取第一段正常介绍文字
    desc = ""
    for pm in re.finditer(r"(?is)<p[^>]*>(.*?)</p>", raw_html):
        pt = html_lib.unescape(re.sub(r"<[^>]+>", " ", pm.group(1)))
        pt = re.sub(r"\s+", " ", pt).strip()
        if len(pt) < 20 or len(pt) > 900:
            continue
        if re.search(r"(最低配置|推荐配置|需要\s*64\s*位|版本介绍|游戏下载|提取码|解压密码|安装路径)", pt):
            continue
        if re.search(r"https?://", pt):
            continue
        desc = pt[:380] + ("…" if len(pt) > 380 else "")
        break
    if not desc and text:
        seg = re.split(r"游戏特色|游戏截图|配置要求|最低配置|版本介绍|更新内容|游戏下载", text)[0]
        seg = re.sub(r"^.*?游戏介绍", "", seg, flags=re.S).strip()
        if len(seg) > 40:
            desc = re.sub(r"\s+", " ", seg)[:380]
    ver = _parse_123zyk_version(text)
    # 图片
    images = []
    for m in re.finditer(r"(?is)<img\b[^>]*>", raw_html):
        tag = m.group(0)
        um = re.search(r"""(?:data-original|data-lazy-src|data-src|src)\s*=\s*["']([^"']+)["']""", tag, re.I)
        if not um:
            continue
        u = html_lib.unescape(um.group(1)).strip()
        if not u.lower().startswith(("http://", "https://")):
            continue
        if re.search(r"\.(svg|ico)(\?|$)", u, re.I):
            continue
        if u not in images:
            images.append(u)
        if len(images) >= 12:
            break
    # 下载区
    down_html = raw_html
    idx = raw_html.rfind("游戏下载")
    if idx >= 0:
        down_html = raw_html[idx:]
    downloads = []
    seen_urls = set()
    for m in re.finditer(r"(?is)(<p[^>]*>.*?</p>|<a\b[^>]*>.*?</a>)", down_html):
        block = m.group(0)
        for am in re.finditer(r"""(?is)<a\b[^>]*href\s*=\s*["']([^"']+)["'][^>]*>(.*?)</a>""", block):
            u = html_lib.unescape(am.group(1)).strip()
            if not u.lower().startswith(("http://", "https://")) or not _is_pan_url(u) or u in seen_urls:
                continue
            seen_urls.add(u)
            block_txt = _strip_html_text(block).replace("\n", " ")
            prefix = re.split(r"https?://", block_txt)[0]
            prefix = re.sub(r"(点击|下载|网盘地址|地址|链接|[：:])", "", prefix).strip(" -·:：")
            anchor_txt = _strip_html_text(am.group(2)).strip()
            if not anchor_txt or anchor_txt.lower().startswith("http"):
                anchor_txt = ""
            raw_label = prefix or anchor_txt or "网盘"
            label = raw_label[:16]
            if "夸克" in label:
                label = "夸克网盘"
            elif "百度" in label or "baidu" in label.lower():
                label = "百度网盘"
            elif "阿里" in label:
                label = "阿里云盘"
            elif "迅雷" in label:
                label = "迅雷云盘"
            cm = re.search(r"(?:提取码|密码)\s*[:：]?\s*([A-Za-z0-9]{4})", block_txt)
            downloads.append({"label": label, "url": u, "code": cm.group(1) if cm else ""})
            if len(downloads) >= 8:
                break
        if len(downloads) >= 8:
            break
    modified = str(post.get("modified") or "").strip()
    modified_ts = 0.0
    if modified:
        try:
            modified_ts = datetime.fromisoformat(modified.replace("Z", "+00:00")).timestamp()
        except Exception:
            try:
                modified_ts = datetime.strptime(modified[:19], "%Y-%m-%dT%H:%M:%S").timestamp()
            except Exception:
                modified_ts = 0.0
    link = str(post.get("link") or "").strip()
    if not link.lower().startswith(("http://", "https://")):
        link = f"{SOURCE_123ZYK_BASE}/{pid}" if pid else ""
    parsed = {
        "provider": "123zyk",
        "post_id": pid,
        "url": link,
        "title": title[:160],
        "name_zh": name_zh,
        "name_en": name_en,
        "description": desc,
        "images": images,
        "downloads": downloads,
        "modified": modified,
        "modified_ts": modified_ts,
        "is_mobile": ("手机版" in title) or ("手机" in title and "版" in title),
    }
    parsed.update(ver)
    return parsed


def _123zyk_search(query, limit=8, timeout=12):
    q0 = str(query or "").strip()
    if not q0:
        return []
    q = clean_query_name(q0) or q0
    urls = [
        f"{SOURCE_123ZYK_API}?search={urllib.parse.quote(q)}&per_page={max(1, min(limit, 12))}&_fields=id,modified,link,title,content",
    ]
    if q != q0:
        urls.append(f"{SOURCE_123ZYK_API}?search={urllib.parse.quote(q0)}&per_page={max(1, min(limit, 12))}&_fields=id,modified,link,title,content")
    posts = None
    last_err = None
    for url in urls:
        try:
            data = _123zyk_api(url, timeout=timeout)
            if isinstance(data, list) and data:
                posts = data
                break
            if isinstance(data, list):
                posts = data
        except Exception as ex:
            last_err = ex
    if posts is None:
        if last_err:
            raise last_err
        return []
    parsed = []
    for p in posts:
        try:
            parsed.append(_parse_123zyk_post(p))
        except Exception:
            continue
    qn = normalize_name(q)
    def score(r):
        best = 0
        for alias in (r.get("name_zh"), r.get("name_en"), r.get("title")):
            an = normalize_name(alias)
            if not an or not qn:
                continue
            if an == qn:
                best = max(best, 100)
            elif an.startswith(qn) or qn.startswith(an):
                best = max(best, 72 - min(18, abs(len(an) - len(qn))))
            elif qn in an or an in qn:
                best = max(best, 55 - min(15, abs(len(an) - len(qn))))
        if r.get("is_mobile"):
            best -= 25
        return best
    parsed.sort(key=lambda r: -score(r))
    return parsed[:limit]


def _123zyk_fetch_post(post_id, timeout=12):
    pid = _123zyk_post_id(post_id)
    if not pid:
        raise ValueError("资源页编号无效")
    data = _123zyk_api(f"{SOURCE_123ZYK_API}/{pid}?_fields=id,modified,link,title,content", timeout=timeout)
    if not isinstance(data, dict) or not data.get("id"):
        raise ValueError("资源页不存在或暂时无法访问")
    return _parse_123zyk_post(data)


def _source_record(parsed, prev=None):
    now = int(time.time())
    src = {
        "provider": "123zyk",
        "post_id": int(parsed.get("post_id") or 0),
        "url": str(parsed.get("url") or ""),
        "title": str(parsed.get("title") or ""),
        "name_zh": str(parsed.get("name_zh") or ""),
        "name_en": str(parsed.get("name_en") or ""),
        "description": str(parsed.get("description") or ""),
        "version": str(parsed.get("version") or ""),
        "version_line": str(parsed.get("version_line") or ""),
        "size": str(parsed.get("size") or ""),
        "size_gb": parsed.get("size_gb"),
        "language": str(parsed.get("language") or ""),
        "has_trainer": bool(parsed.get("has_trainer")),
        "version_notes": list(parsed.get("version_notes") or [])[:8],
        "modified": str(parsed.get("modified") or ""),
        "modified_ts": float(parsed.get("modified_ts") or 0),
        "downloads": [
            {"label": str(d.get("label") or "网盘"), "url": str(d.get("url") or ""), "code": str(d.get("code") or "")}
            for d in (parsed.get("downloads") or []) if _is_pan_url(d.get("url"))
        ][:8],
        "images": [str(u) for u in (parsed.get("images") or []) if str(u).lower().startswith(("http://", "https://"))][:12],
        "checked_at": now,
        "latest_version": str(parsed.get("version") or ""),
        "latest_version_line": str(parsed.get("version_line") or ""),
        "latest_modified": str(parsed.get("modified") or ""),
        "latest_modified_ts": float(parsed.get("modified_ts") or 0),
        "update_available": False,
    }
    src["ack_modified_ts"] = src["modified_ts"]
    src["ack_version"] = src["version"]
    return src


def _download_123zyk_cover(game, image_urls):
    gid = game.get("id")
    if not gid:
        return False
    for url in image_urls or []:
        if not str(url).lower().startswith(("http://", "https://")):
            continue
        try:
            raw = http_fetch(url, timeout=18, headers={
                "Referer": SOURCE_123ZYK_BASE + "/",
                "Accept": "image/avif,image/webp,image/apng,image/*,*/*;q=0.8",
            })
        except Exception:
            continue
        if not raw or len(raw) < 1200 or len(raw) > 18 * 1024 * 1024:
            continue
        if raw[:3] == b"\xff\xd8\xff":
            ext = "jpg"
        elif raw[:8] == b"\x89PNG\r\n\x1a\n":
            ext = "png"
        elif raw[:4] == b"RIFF" and raw[8:12] == b"WEBP":
            ext = "webp"
        else:
            continue
        try:
            COVER_DIR.mkdir(parents=True, exist_ok=True)
            _remove_custom_covers(gid)
            dest = COVER_DIR / f"{gid}_custom.{ext}"
            tmp = COVER_DIR / f"{gid}_custom.tmp"
            with open(tmp, "wb") as f:
                f.write(raw)
            os.replace(tmp, dest)
        except Exception:
            try:
                os.remove(COVER_DIR / f"{gid}_custom.tmp")
            except Exception:
                pass
            continue
        now = int(time.time())
        rel = f"covers/{dest.name}"
        game["cover_custom"] = rel
        game["cover"] = rel
        game["cover_ts"] = now
        game["hero"] = rel
        game["hero_custom"] = True
        game["hero_ts"] = now
        game["cover_source"] = "123zyk"
        game["steam_synced_at"] = now
        return True
    return False


def apply_123zyk_to_game(game, parsed, force_cover=False):
    """把资源页资料写进游戏记录；默认保留用户自定义封面。"""
    prev = game.get("source") if isinstance(game.get("source"), dict) else None
    src = _source_record(parsed, prev)
    game["source"] = src
    if parsed.get("size_gb") and not game.get("size_gb"):
        game["size_gb"] = parsed["size_gb"]
    cover_ok = False
    custom_kept = False
    cover_rel = str(game.get("cover_custom") or "")
    cover_exists = bool(game.get("cover")) and bool(cover_rel) and (BASE / cover_rel).is_file()
    cur_src = str(game.get("cover_source") or "").lower()
    need_cover = bool(parsed.get("images")) and (
        force_cover or not game.get("cover") or not cover_exists or cur_src == "123zyk"
    )
    if cur_src == "custom" and cover_exists and not force_cover:
        need_cover = False
        custom_kept = True
    elif need_cover:
        cover_ok = _download_123zyk_cover(game, parsed.get("images") or [])
        if not cover_ok and cover_exists and cur_src == "custom":
            custom_kept = True
    return {"cover_ok": cover_ok, "custom_kept": custom_kept}


def _123zyk_find_match(name, exe_stem=""):
    """按名称精确匹配（忽略标点/空格）资源页，避免自动回退时配错游戏。"""
    queries = []
    for q in (name, clean_query_name(name), prettify_exe_stem(exe_stem)):
        q = str(q or "").strip()
        if q and q not in queries:
            queries.append(q)
    for q in queries[:3]:
        qn = normalize_name(q)
        if not qn or len(qn) < 2:
            continue
        try:
            results = _123zyk_search(q, limit=6, timeout=10)
        except Exception:
            continue
        for r in results:
            aliases = (r.get("name_zh"), r.get("name_en"), r.get("title"))
            if any(normalize_name(a) == qn for a in aliases if a):
                return r
    return None


def auto_123zyk_fallback(game):
    parsed = None
    src = game.get("source") if isinstance(game.get("source"), dict) else {}
    if src.get("provider") == "123zyk" and src.get("post_id"):
        try:
            parsed = _123zyk_fetch_post(int(src["post_id"]), timeout=10)
        except Exception:
            parsed = None
    if parsed is None:
        parsed = _123zyk_find_match(game.get("name"), Path(str(game.get("exe") or "")).stem)
    if not parsed:
        return False, ""
    try:
        res = apply_123zyk_to_game(game, parsed, force_cover=False)
    except Exception:
        log("auto_123zyk_fallback apply error: " + traceback.format_exc().splitlines()[-1])
        return False, ""
    if res.get("cover_ok"):
        return True, "Steam 没找到，已从 ffeus 资源库补全封面和资料"
    if res.get("custom_kept"):
        return True, "已关联 ffeus 资源库资料（保留你的自定义封面）"
    return True, "已从 ffeus 资源库补全游戏资料"


def check_123zyk_updates(game_id=None):
    data = load_data()
    games = [g for g in data.get("games", []) if isinstance(g.get("source"), dict) and g["source"].get("provider") == "123zyk" and g["source"].get("post_id")]
    if game_id:
        games = [g for g in games if g.get("id") == game_id]
        if not games:
            return {"checked": 0, "updated": [], "errors": ["这款游戏还没有关联 ffeus 资源库页面"], "update_available": False}
    games = games[:60]
    if not games:
        return {"checked": 0, "updated": [], "errors": [], "message": "还没有游戏关联 ffeus 资源库页面"}

    def work(g):
        try:
            return g.get("id"), _123zyk_fetch_post(int(g["source"]["post_id"]), timeout=12), None
        except Exception as ex:
            return g.get("id"), None, str(ex)[:80]

    results = []
    with ThreadPoolExecutor(max_workers=min(3, len(games))) as ex:
        futs = [ex.submit(work, g) for g in games]
        for fut in as_completed(futs):
            try:
                results.append(fut.result())
            except Exception as ex:
                results.append((None, None, str(ex)[:80]))
    fresh = load_data()
    by_id = {g.get("id"): g for g in fresh.get("games", [])}
    updated = []
    errors = []
    now = int(time.time())
    for gid, parsed, err in results:
        g = by_id.get(gid)
        if not g or not isinstance(g.get("source"), dict):
            continue
        src = g["source"]
        if err or not parsed:
            errors.append((g.get("name") or gid) + "：" + (err or "读取失败"))
            continue
        src["checked_at"] = now
        src["downloads"] = [
            {"label": str(d.get("label") or "网盘"), "url": str(d.get("url") or ""), "code": str(d.get("code") or "")}
            for d in (parsed.get("downloads") or []) if _is_pan_url(d.get("url"))
        ][:8]
        if parsed.get("images"):
            src["images"] = parsed["images"][:12]
        new_ts = float(parsed.get("modified_ts") or 0)
        new_ver = str(parsed.get("version") or "")
        seen_ts = max(float(src.get("modified_ts") or 0), float(src.get("ack_modified_ts") or 0))
        seen_ver = str(src.get("ack_version") if src.get("ack_version") is not None else (src.get("version") or ""))
        has_update = (new_ts > seen_ts + 1) or bool(new_ver and seen_ver and new_ver != seen_ver)
        src["latest_version"] = new_ver
        src["latest_version_line"] = str(parsed.get("version_line") or "")
        src["latest_modified"] = str(parsed.get("modified") or "")
        src["latest_modified_ts"] = new_ts
        src["update_available"] = bool(has_update)
        if has_update:
            updated.append(g.get("name") or gid)
    if games:
        save_data(fresh)
    target_src = None
    if game_id:
        g = by_id.get(game_id) or {}
        target_src = g.get("source") if isinstance(g.get("source"), dict) else None
    return {
        "checked": len(games) - len(errors),
        "updated": updated,
        "errors": errors,
        "update_available": bool(target_src and target_src.get("update_available")),
    }


# ----------------------------------------------------------------------------
# 自动扫描（游戏 + 修改器）
# ----------------------------------------------------------------------------
SKIP_DIR_NAMES = {
    "windows", "$recycle.bin", "system volume information", "programdata", "recovery",
    "perflogs", "msocache", "config.msi", "documents and settings", "users", "appdata",
    "application data", "node_modules", ".git", ".svn", ".hg", "__pycache__", "site-packages",
    ".venv", "venv", "winsxs", "windowsapps", "common files", "internet explorer",
    "windows defender", "windows nt", "dotnet", "microsoft.net", "reference assemblies",
    "installshield installation information", "package cache", "nvidia corporation",
    "amd", "intel", "realtek", "driverstore", "temp", "tmp", ".cache", "cache", "logs",
    "crashdumps", "webcache", "inetcookies", "cookies", "temporary internet files",
    "temporary internet files", "onedrivetemp", "windows mail", "windows media player",
    "windows photo viewer", "windows sidebar", "windows security", "windows portable devices",
    "boot", "efi", "system32", "syswow64", "servicing", "softwaredistribution", "assembly",
    "gac", "gac_msil", "downloading", "shadercache", "workshop", "appdataLocal",
    # 非游戏附属目录 / 启动器组件目录
    "rail_apps", "erd_artbookost", "artbookost", "artbook", "soundtrack",
    "advguide", "artwork_minisoundtrack", "leagueclient"
}
# 目录名包含这些关键词就整棵跳过（原声带、画册、指南等附加内容）
SKIP_DIR_SUBSTRINGS = (
    "artbook", "soundtrack", "mini soundtrack", "adventure guide", "advguide",
    "artwork_minisoundtrack", "digitalartbook",
)
CONTAINER_NAMES = {
    "games", "game", "steamapps", "steam", "steamlibrary", "program files",
    "program files (x86)", "wegameapps", "downloads", "download", "下载", "迅雷下载",
    "baidunetdiskdownload", "desktop", "桌面", "documents", "文档", "users", "user",
    "epic games", "gog games", "xboxgames", "software", "tools", "绿色软件", "单机游戏",
    "common", "steamappscommon", "apps", "applications", "portable", "便携版", "绿色版",
}
RUNTIME_DIR_NAMES = {
    "bin", "bin64", "bin32", "binaries", "win64", "win32", "x64", "x86", "system",
    "64", "32", "release", "retail", "client", "app", "application", "gamefiles",
}
PF_ALLOW = ("steam", "epic games", "gog", "ubisoft", "wegame", "rockstar", "xboxgames", "ea games", "origin", "battle.net")
HUB_DIR_LOWER = os.path.normcase(str(BASE)).lower()

_LAUNCH_NOTE_CACHE = {}
_LAUNCH_NOTE_LOCK = threading.Lock()
_LAUNCH_NOTE_TTL = 240.0


def _read_text_auto(path, max_bytes=96 * 1024):
    try:
        raw = Path(path).read_bytes()[:max_bytes]
    except Exception:
        return ""
    if raw.startswith((b"\xff\xfe", b"\xfe\xff")):
        encs = ("utf-16", "utf-8-sig", "gb18030")
    else:
        encs = ("utf-8-sig", "utf-8", "gb18030", "big5", "latin-1")
    for enc in encs:
        try:
            return raw.decode(enc)
        except Exception:
            continue
    return ""


def _is_within_dir(child, parent):
    try:
        cp = os.path.normcase(os.path.abspath(str(child)))
        pp = os.path.normcase(os.path.abspath(str(parent)))
        return os.path.commonpath([cp, pp]) == pp
    except Exception:
        return False


def _find_launch_note_file(root):
    queue = [(root, 0)]
    checked = 0
    best = None
    while queue and checked < 500:
        d, depth = queue.pop(0)
        try:
            with os.scandir(d) as it:
                entries = list(it)
        except OSError:
            continue
        checked += 1
        for e in entries:
            try:
                if e.is_file(follow_symlinks=False):
                    nm = e.name
                    low = nm.lower()
                    if low.endswith((".txt", ".md", ".rtf")) and any(k in nm for k in ("启动说明", "启动必看", "启动", "游戏说明")):
                        pri = 0 if "启动说明" in nm else (1 if "启动" in nm else 2)
                        try:
                            dist = len(Path(e.path).relative_to(root).parts) - 1
                        except Exception:
                            dist = 9
                        cand = (pri, dist, nm)
                        if best is None or cand < best:
                            best = cand
                            best_path = e.path
                elif e.is_dir(follow_symlinks=False) and depth < 2:
                    sl = e.name.lower()
                    if e.name.startswith(".") or sl in SKIP_DIR_NAMES or sl in (
                        "redist", "_commonredist", "redistributables", "support", "supportfiles",
                        "engine", "content", "paks", "__pycache__", "node_modules",
                    ):
                        continue
                    queue.append((e.path, depth + 1))
            except OSError:
                continue
    return best_path if best else ""


def _collect_game_exes(root, max_exes=320, max_dirs=180):
    out = []
    queue = [(root, 0)]
    seen = 0
    while queue and len(out) < max_exes and seen < max_dirs:
        d, depth = queue.pop(0)
        seen += 1
        try:
            with os.scandir(d) as it:
                entries = list(it)
        except OSError:
            continue
        for e in entries:
            try:
                if e.is_file(follow_symlinks=False):
                    if e.name.lower().endswith(".exe"):
                        try:
                            sz = e.stat(follow_symlinks=False).st_size
                        except OSError:
                            sz = 0
                        out.append((e.path, e.name, sz))
                elif e.is_dir(follow_symlinks=False) and depth < 5:
                    sl = e.name.lower()
                    if e.name.startswith(".") or sl in SKIP_DIR_NAMES or sl in (
                        "redist", "_commonredist", "redistributables", "__pycache__", "node_modules",
                    ):
                        continue
                    queue.append((e.path, depth + 1))
            except OSError:
                continue
    return out


def find_launch_note_info(root, preferred_exe="", use_cache=True):
    """读取游戏目录里的“游戏启动说明”并找出说明里提到的启动 exe。"""
    root = str(root or "").strip()
    if not root or not os.path.isdir(root):
        return {"found": False}
    root = os.path.normpath(root)
    pre = os.path.normcase(str(preferred_exe or ""))
    cache_key = (os.path.normcase(root), pre)
    now = time.time()
    if use_cache:
        with _LAUNCH_NOTE_LOCK:
            hit = _LAUNCH_NOTE_CACHE.get(cache_key)
            if hit and now - hit[0] < _LAUNCH_NOTE_TTL:
                return copy.deepcopy(hit[1])
    note_file = _find_launch_note_file(root)
    if not note_file:
        res = {"found": False}
    else:
        text = _read_text_auto(note_file) or ""
        low_text = text.casefold()
        mentioned = []
        for p, nm, sz in _collect_game_exes(root):
            pos = low_text.find(nm.casefold())
            if pos < 0:
                continue
            try:
                helper = 1 if is_helper_exe(nm) else 0
            except Exception:
                helper = 0
            try:
                nongame = 1 if is_non_game_exe(nm, p) else 0
            except Exception:
                nongame = 0
            try:
                dist = len(Path(p).relative_to(root).parts) - 1
            except Exception:
                dist = 9
            mentioned.append((helper, nongame, pos, dist, -int(sz or 0), p, nm))
        mentioned.sort(key=lambda x: x[:5])
        chosen = mentioned[0] if mentioned else None
        res = {
            "found": True,
            "file": note_file,
            "file_name": os.path.basename(note_file),
            "text": text[:1200],
            "exe": chosen[5] if chosen else "",
            "exe_name": chosen[6] if chosen else "",
        }
    if use_cache:
        with _LAUNCH_NOTE_LOCK:
            _LAUNCH_NOTE_CACHE[cache_key] = (now, copy.deepcopy(res))
    return res


def path_warning_for(root):
    """资源站建议安装路径只用英文/数字；发现中文或明显特殊符号时提示。"""
    root = str(root or "").strip()
    if not root:
        return ""
    drive, tail = os.path.splitdrive(root)
    if re.search(r"[^\x00-\x7f]", tail or root):
        return "路径里有中文或特殊符号，部分游戏可能启动失败或读档异常，建议改成纯英文、数字路径。"
    if re.search(r"[^\w\s.\\/\-\(\)\[\]]", tail or root):
        return "路径里有特殊符号，部分游戏可能启动失败，建议改成纯英文、数字路径。"
    return ""


def fixed_drives():
    if not IS_WINDOWS:
        return ["/"]
    out = []
    try:
        mask = ctypes.windll.kernel32.GetLogicalDrives()
        for i in range(26):
            if mask & (1 << i):
                root = f"{chr(65 + i)}:\\"
                if ctypes.windll.kernel32.GetDriveTypeW(root) == 3:  # DRIVE_FIXED
                    out.append(root)
    except Exception:
        log("fixed_drives error: " + traceback.format_exc())
    return out


def is_helper_exe(name):
    n = str(name or "").lower()
    stem = n[:-4] if n.endswith(".exe") else n
    for x in ("unins", "crashhandler", "crashpad", "crashreport", "werfault", "bugsplat",
              "sndrpt", "vcredist", "vc_redist", "dxsetup", "dxwebsetup", "oalinst",
              "easyanticheat", "start_protected_game", "unitycrashhandler", "redist", "keygen"):
        if x in stem:
            return True
    if stem in ("setup", "install", "installer", "uninstall", "update", "updater", "patch",
                "activate", "activation", "register", "benchmark", "notification",
                "createprocess", "dxdiag") or stem.endswith("setup") or stem.endswith("crash"):
        return True
    return False


# 明确不是游戏的可执行文件（启动器、开发工具、驱动、安装器等）
NON_GAME_EXE_EXACT = {
    "steam", "steamservice", "steamwebhelper", "steamerrorreporter", "gameoverlayui",
    "wegame", "wegamelauncher", "epicgameslauncher", "epicwebhelper", "ubisoftextension",
    "uplay", "upc", "origin", "eaapp", "eadesktop", "battle.net", "battlenet",
    "rockstarlauncher", "socialclub", "goggalaxy", "pycharm", "pycharm64", "idea64",
    "webstorm64", "excel", "winword", "powerpnt", "onenote", "outlook", "msedgewebview2",
    "drvceo", "drvceonw", "wallpaperui", "wallpaper32", "wallpaper64",
}
NON_GAME_EXE_PARTS = (
    "steamwebhelper", "steamservice", "steamerrorreporter", "epicwebhelper", "ubisoft",
    "wegame", "pycharm", "jetbrains", "webview", "drvceo", "nvidia", "geforce",
    "wallpaper", "setup", "installer", "redist", "vcredist", "unins", "crash",
    "update", "updater", "notifier", "helper", "benchmark", "driver",
    "runtime", "repair", "运行库",
    # 游戏附带的画册 / 原声带 / 攻略指南，以及 WeGame / 英雄联盟客户端组件
    "artbook", "artwork", "soundtrack", "minisoundtrack", "digitalartbook",
    "advguide", "adventureguide", "adventure guide",
    "leagueclient", "league of legends", "leagueoflegends",
    "tfttencent", "tft client", "tftclient", "riotclient",
)
# 路径关键词：命中就认为不是游戏（工具、补丁、启动器目录等）
SKIP_GAME_PATH_KEYWORDS = (
    "wallpaper engine", "wallpaper_engine", "steam++", "watt toolkit", "webview2",
    "ubisoft game launcher", "r18patch", "运行库", "一键入库", "pycharm",
    "驱动总裁", "steamworks shared", "steam controller configs", "steamvr",
    "steam\\bin", "steam\\package", "\\steam\\steamapps\\workshop",
    "microsoft office", "office16", "office15", "\\wegame\\", "\\program files (x86)\\wegame",
    "\\rail_apps\\", "\\erd_artbookost\\", "\\artbookost\\", "\\artbook\\",
    "\\soundtrack\\", "\\advguide\\", "\\artwork_minisoundtrack\\",
    "\\leagueclient\\",
)
STEAM_NON_GAME_NAMES = (
    "wallpaper engine", "steamworks shared", "steamvr", "steam controller",
    "soundpad", "lossless scaling", "steam video", "steam music",
    "soundtrack", "artbook", "digital artbook", "original soundtrack", "art book",
    "adventure guide",
)
COLLECT_SKIP_BASES = {"steam", "steamlibrary", "steamapps", "common", "program files", "program files (x86)"}


def is_non_game_exe(name, path=""):
    n = str(name or "").lower()
    stem = n[:-4] if n.endswith(".exe") else n
    norm = stem.replace("_", " ").replace("-", " ")
    if stem in NON_GAME_EXE_EXACT:
        return True
    for x in NON_GAME_EXE_PARTS:
        if x in stem or x in norm:
            return True
    low = str(path or "").replace("/", "\\").lower()
    for k in SKIP_GAME_PATH_KEYWORDS:
        if k in low:
            return True
    return False


def probe_signals(path, base_sig=None):
    """从 exe 所在目录向上（穿过 bin/Win64 等运行时目录）汇总游戏特征。"""
    sig = set(base_sig or [])
    d = Path(path)
    for _ in range(4):
        try:
            with os.scandir(d) as it:
                for e in it:
                    low = e.name.lower()
                    try:
                        isd = e.is_dir(follow_symlinks=False)
                    except OSError:
                        continue
                    if not isd:
                        if low == "steam_appid.txt":
                            sig.add("steam_appid")
                        elif low in ("steam_api64.dll", "steam_api.dll", "steam_emu.ini"):
                            sig.add("steam_api")
                        elif low == "unityplayer.dll":
                            sig.add("unity")
                        elif low == "gameassembly.dll":
                            sig.add("mono")
                        elif low.endswith((".pak", ".forge", ".xp3", ".vpk", ".rpf", ".pck")):
                            sig.add("archive")
                    elif low in ("engine", "content", "data", "gamefiles"):
                        sig.add("data")
        except OSError:
            pass
        if d.name.lower() not in RUNTIME_DIR_NAMES and d.name.lower() not in ("win64", "win32", "binaries", "bin"):
            break
        parent = d.parent
        if parent == d:
            break
        if not os.path.splitdrive(str(parent))[1].strip("\\/"):
            break
        d = parent
    return sig


def exe_score(exe_name, size, sig, dir_path, context_names=()):
    stem = exe_name[:-4].lower() if exe_name.lower().endswith(".exe") else exe_name.lower()
    score = 0.0
    mb = size / (1024 * 1024.0)
    if mb >= 200:
        score += 6
    elif mb >= 50:
        score += 5
    elif mb >= 10:
        score += 4
    elif mb >= 2:
        score += 2.5
    elif mb >= 0.3:
        score += 1
    else:
        score += 0.2
    if "launcher" in stem:
        score -= 1.2
    if any(x in stem for x in ("shipping", "win64", "x64", "dx12", "main", "game")):
        score += 0.6
    if "steam_appid" in sig:
        score += 0.6
    ns_dir = normalize_name(os.path.basename(dir_path))
    ns_exe = normalize_name(stem)
    if ns_dir and ns_exe and (ns_dir in ns_exe or ns_exe in ns_dir):
        score += 2.5
    for cn in context_names:
        nc = normalize_name(cn)
        if nc and ns_exe and (nc == ns_exe or nc in ns_exe or ns_exe in nc):
            score += 3.0
            break
    pl = dir_path.lower()
    if any(x in pl for x in ("redist", "easyanticheat", "\\engine\\", "\\_commonredist\\", "installer", "steamworks shared", "steam controller configs")):
        score -= 4
    return score


def compute_game_root(exe_dir):
    d = os.path.normpath(exe_dir)
    for _ in range(9):
        parent = os.path.dirname(d)
        if not parent or parent == d:
            break
        pd = os.path.splitdrive(parent)[1].strip("\\/")
        if not pd:  # 盘符根目录
            break
        pbase = os.path.basename(parent).lower()
        if pbase in CONTAINER_NAMES:
            break
        if pbase in ("bin", "binaries", "bin64", "bin32"):
            d = parent
            continue
        cur = os.path.basename(d).lower()
        try:
            others = 0
            with os.scandir(parent) as it:
                for e in it:
                    if e.name.lower() != cur and e.is_dir(follow_symlinks=False):
                        others += 1
                        break
        except OSError:
            others = 1
        if others == 0 or cur in RUNTIME_DIR_NAMES:
            d = parent
            continue
        break
    return d


def scan_anchor_root(root):
    """扫描去重用：如果根目录是 Game/Binaries 这类运行时目录，再往上提一层。"""
    r = os.path.normpath(root)
    base = os.path.basename(r).lower()
    if base in RUNTIME_DIR_NAMES or base == "game":
        parent = os.path.dirname(r)
        if parent and parent != r and os.path.splitdrive(parent)[1].strip("\\/") and os.path.basename(parent).lower() not in CONTAINER_NAMES:
            return parent
    return r


def norm_game_name(name):
    """用于判断“同一个游戏”的宽松名字键（忽略空格、标点和常见装饰符）。"""
    s = str(name or "").strip().lower()
    s = re.sub(r"[\s:：\-_·—–()（）\[\]【】《》\"'’]+", "", s)
    return s


def guess_game_name(exe_path, root):
    """没有 Steam 官方名时，从目录名 / exe 名猜一个可读名称。"""
    exe_name = os.path.basename(exe_path)
    exe_title = prettify_exe_stem(exe_name)
    d = os.path.dirname(exe_path)
    root_n = os.path.normcase(os.path.normpath(root))
    segs = []
    cur = os.path.normpath(d)
    while True:
        cur_n = os.path.normcase(cur)
        if cur_n == root_n or len(segs) > 6:
            break
        segs.append(os.path.basename(cur))
        parent = os.path.dirname(cur)
        if parent == cur:
            break
        cur = parent
    try:
        segs.append(os.path.basename(os.path.normpath(root)))
    except Exception:
        pass
    generic = {"bin", "bin64", "bin32", "binaries", "win64", "win32", "x64", "x86", "system",
               "64", "32", "release", "retail", "client", "app", "application", "build",
               "gamefiles", "common", "steamapps", "steamlibrary", "steam", "games", "game"}
    for seg in segs:
        s = (seg or "").strip()
        low = s.lower()
        if not s or low in generic:
            continue
        if re.match(r"^K\d{2,5}$", s, re.I) or s.isdigit():
            continue
        if len(s) <= 5 and s.isascii() and not re.search(r"[aeiouyAEIOUY]", s):
            continue  # 像 HSSM、KCD2 这种缩写
        if len(s) < 2:
            continue
        return s
    return exe_title or Path(exe_path).stem


def dir_size_bytes(path):
    total = 0
    stack = [path]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        else:
                            total += e.stat(follow_symlinks=False).st_size
                    except OSError:
                        pass
        except OSError:
            pass
    return total


# ----------------------------------------------------------------------------
# 存档保护：定位、自动/手动备份、恢复与快照
# ----------------------------------------------------------------------------
_SAVE_LOCK = threading.Lock()


def _norm_key_path(p):
    try:
        return os.path.normcase(os.path.normpath(str(p)))
    except Exception:
        return ""


def _safe_component(s):
    return re.sub(r"[^A-Za-z0-9_\-]", "", str(s or "")) or "x"


def _game_root_dir(game):
    exe = str((game or {}).get("exe") or "")
    if not exe:
        return ""
    try:
        return compute_game_root(os.path.dirname(exe))
    except Exception:
        return os.path.dirname(exe)


def expand_save_spec(spec, game):
    """把用户填写的存档路径展开成绝对路径。支持 %APPDATA%、{game_dir}、相对游戏目录。"""
    raw = str(spec or "").strip().strip('"')
    if not raw:
        return ""
    root = _game_root_dir(game)
    if root:
        raw = re.sub(r"\{game_dir\}", lambda _m: root, raw, flags=re.I)
        raw = re.sub(r"\{game\}", lambda _m: root, raw, flags=re.I)
        raw = raw.replace("%GAME_DIR%", root).replace("%GAME%", root)
    raw = os.path.expanduser(os.path.expandvars(raw))
    if not os.path.isabs(raw):
        if not root:
            return ""
        raw = os.path.join(root, raw)
    raw = os.path.normpath(raw)
    if re.search(r"\{[a-zA-Z_]+\}|%[^%]+%", raw):
        return ""
    if os.path.splitdrive(raw)[1].strip("\\/") == "":
        return ""
    return raw


def _protected_save_roots():
    vals = [
        os.environ.get("USERPROFILE"), os.environ.get("APPDATA"),
        os.environ.get("LOCALAPPDATA"), os.environ.get("ProgramData"),
        os.environ.get("SystemRoot") or os.environ.get("WINDIR"),
    ]
    out = []
    for v in vals:
        if v:
            out.append(_norm_key_path(v))
    for v in (r"C:\Windows", r"C:\Program Files", r"C:\Program Files (x86)", r"C:\ProgramData"):
        out.append(_norm_key_path(v))
    return set(out)


_PROTECTED_SAVE_ROOTS = _protected_save_roots()


def _is_dangerous_save_path(p):
    if not p:
        return True
    low = _norm_key_path(p)
    if not low:
        return True
    if low in _PROTECTED_SAVE_ROOTS:
        return True
    base_low = _norm_key_path(BASE)
    backup_low = _norm_key_path(SAVE_BACKUP_DIR)
    if low == base_low or base_low.startswith(low + os.sep):
        return True
    if low == backup_low or low.startswith(backup_low + os.sep):
        return True
    return False


def resolve_save_paths(game):
    """返回 [{spec, path, exists, kind}]，不访问大目录，只做 stat。"""
    out = []
    seen = set()
    for spec in (game.get("save_paths") or []):
        raw = str(spec or "").strip()
        if not raw:
            continue
        p = expand_save_spec(raw, game)
        key = (raw.lower(), _norm_key_path(p))
        if key in seen:
            continue
        seen.add(key)
        exists = bool(p) and os.path.exists(p) and not _is_dangerous_save_path(p)
        kind = ""
        if exists:
            kind = "dir" if os.path.isdir(p) else "file"
        out.append({"spec": raw, "path": p, "exists": exists, "kind": kind})
    return out


def _collect_save_files(root):
    """清点存档目录里的文件；跳过符号链接，返回 (files, total_bytes, error)。"""
    files = []
    total = 0
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            sz = e.stat(follow_symlinks=False).st_size
                            total += sz
                            files.append((os.path.relpath(e.path, root), e.path, sz))
                            if len(files) > MAX_SAVE_BACKUP_FILES:
                                return [], 0, f"存档文件夹文件太多（超过 {MAX_SAVE_BACKUP_FILES} 个），可能不是存档目录"
                            if total > MAX_SAVE_BACKUP_BYTES:
                                return [], 0, "存档文件夹太大（超过 3 GB），可能选错了目录"
                    except OSError:
                        pass
        except OSError as ex:
            return [], 0, f"读取存档目录失败：{ex}"
    return files, total, ""


def _save_backup_root(gid):
    return SAVE_BACKUP_DIR / _safe_component(gid)


def _read_backup_meta(folder):
    try:
        p = Path(folder) / "meta.json"
        if not p.is_file():
            return None
        meta = json.loads(p.read_text(encoding="utf-8"))
        return meta if isinstance(meta, dict) else None
    except Exception:
        return None


def list_save_backups(gid, limit=30):
    root = _save_backup_root(gid)
    if not root.is_dir():
        return []
    out = []
    try:
        for e in os.scandir(root):
            if not e.is_dir(follow_symlinks=False) or e.name.startswith("."):
                continue
            meta = _read_backup_meta(e.path)
            if not meta:
                continue
            items = []
            for it in (meta.get("items") or []):
                items.append({
                    "spec": it.get("spec", ""), "kind": it.get("kind", ""),
                    "files": int(it.get("files") or 0), "bytes": int(it.get("bytes") or 0),
                })
            out.append({
                "id": meta.get("id") or e.name,
                "game_id": gid,
                "reason": meta.get("reason") or "manual",
                "created_at": float(meta.get("created_at") or 0),
                "created_text": meta.get("created_text") or "",
                "total_bytes": int(meta.get("total_bytes") or 0),
                "file_count": int(meta.get("file_count") or 0),
                "items": items,
                "missing": meta.get("missing") or [],
            })
    except Exception:
        log("list_save_backups error: " + traceback.format_exc())
    out.sort(key=lambda x: x.get("created_at") or 0, reverse=True)
    return out[:limit]


def _prune_save_backups(gid, keep=30):
    root = _save_backup_root(gid)
    if not root.is_dir():
        return
    entries = []
    for e in root.iterdir():
        if not e.is_dir() or e.name.startswith("."):
            continue
        meta = _read_backup_meta(e) or {}
        entries.append((float(meta.get("created_at") or 0), e))
    entries.sort(key=lambda x: x[0], reverse=True)
    for _ts, folder in entries[keep:]:
        try:
            shutil.rmtree(folder)
        except Exception:
            log("prune save backup failed: " + traceback.format_exc())


def _remove_path_hard(path):
    p = Path(path)
    if not p.exists():
        return

    def onerr(func, fp, exc_info):
        try:
            os.chmod(fp, 0o777)
            func(fp)
        except Exception:
            raise exc_info[1]

    if p.is_dir():
        shutil.rmtree(p, onerror=onerr)
    else:
        try:
            os.chmod(p, 0o777)
        except Exception:
            pass
        p.unlink()


def create_save_backup(gid, reason="manual", game=None):
    """把游戏已配置的存档位置复制到 save_backups/<gid>/<id>/。返回 {ok, backup} 或 {ok:False, code, error}。"""
    if game is None:
        data = load_data()
        game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
    if not game:
        return {"ok": False, "code": "no_game", "error": "游戏不存在"}
    specs = [str(x).strip() for x in (game.get("save_paths") or []) if str(x).strip()]
    if not specs:
        return {"ok": False, "code": "no_paths", "error": "还没有设置存档位置"}
    plans = []
    missing = []
    total_bytes = 0
    total_files = 0
    for spec in specs:
        p = expand_save_spec(spec, game)
        if not p or _is_dangerous_save_path(p) or not os.path.exists(p):
            missing.append(spec)
            continue
        if os.path.isdir(p):
            files, sz, err = _collect_save_files(p)
            if err:
                return {"ok": False, "code": "too_big", "error": err}
            total_files += len(files)
            total_bytes += sz
            if total_files > MAX_SAVE_BACKUP_FILES or total_bytes > MAX_SAVE_BACKUP_BYTES:
                return {"ok": False, "code": "too_big", "error": "存档文件太多或太大（上限 20000 个文件 / 3 GB），可能选错了目录"}
            plans.append({"spec": spec, "resolved": p, "kind": "dir", "files": files, "bytes": sz})
        elif os.path.isfile(p):
            try:
                sz = os.path.getsize(p)
            except OSError as ex:
                return {"ok": False, "code": "copy_failed", "error": f"读取存档失败：{ex}"}
            total_files += 1
            total_bytes += sz
            plans.append({"spec": spec, "resolved": p, "kind": "file", "files": [(os.path.basename(p), p, sz)], "bytes": sz})
    if not plans:
        return {"ok": False, "code": "missing", "error": "这些存档位置现在都不存在，没有可备份的文件", "missing": missing}

    reason = re.sub(r"[^a-z_]", "", str(reason or "manual").lower()) or "manual"
    now = time.time()
    bid = datetime.now().strftime("%Y%m%d_%H%M%S") + "_" + reason + "_" + secrets.token_hex(2)
    root = _save_backup_root(gid)
    tmp = root / (".tmp_" + bid)
    final = root / bid
    try:
        with _SAVE_LOCK:
            root.mkdir(parents=True, exist_ok=True)
            (tmp / "data").mkdir(parents=True, exist_ok=True)
            meta_items = []
            for idx, plan in enumerate(plans):
                store_rel = f"data/p{idx}"
                if plan["kind"] == "dir":
                    store_dir = tmp / store_rel
                    store_dir.mkdir(parents=True, exist_ok=True)
                    for rel, full, _sz in plan["files"]:
                        dst = store_dir / rel
                        dst.parent.mkdir(parents=True, exist_ok=True)
                        shutil.copy2(full, dst)
                    meta_items.append({
                        "idx": idx, "spec": plan["spec"], "resolved": plan["resolved"],
                        "kind": "dir", "store": store_rel,
                        "files": len(plan["files"]), "bytes": plan["bytes"],
                    })
                else:
                    store_dir = tmp / store_rel
                    store_dir.mkdir(parents=True, exist_ok=True)
                    fname = plan["files"][0][0]
                    shutil.copy2(plan["files"][0][1], store_dir / fname)
                    meta_items.append({
                        "idx": idx, "spec": plan["spec"], "resolved": plan["resolved"],
                        "kind": "file", "store": store_rel + "/" + fname,
                        "files": 1, "bytes": plan["bytes"],
                    })
            meta = {
                "version": 1,
                "id": bid,
                "game_id": gid,
                "game_name": game.get("name") or "",
                "reason": reason,
                "created_at": now,
                "created_text": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "total_bytes": total_bytes,
                "file_count": total_files,
                "items": meta_items,
                "missing": missing,
            }
            (tmp / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
            os.rename(tmp, final)
            _prune_save_backups(gid)
        return {"ok": True, "backup": meta}
    except Exception as ex:
        log("create_save_backup error: " + traceback.format_exc())
        try:
            if tmp.exists():
                shutil.rmtree(tmp)
        except Exception:
            pass
        return {"ok": False, "code": "copy_failed", "error": "复制存档失败：" + str(ex)}


def restore_save_backup(gid, backup_id):
    """恢复指定备份：先给当前存档留一份 pre_restore 快照，再覆盖回去。"""
    backup_id = os.path.basename(str(backup_id or "").strip())
    if not re.match(r"^[0-9]{8}_[0-9]{6}_[a-z_]+_[0-9a-f]{4}$", backup_id):
        return {"ok": False, "error": "备份编号无效"}
    data = load_data()
    game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
    if not game:
        return {"ok": False, "error": "游戏不存在"}
    folder = _save_backup_root(gid) / backup_id
    meta = _read_backup_meta(folder)
    if not meta:
        return {"ok": False, "error": "找不到这个备份"}
    procs = process_names()
    if game_running(game, procs):
        return {"ok": False, "error": "游戏正在运行，请先退出游戏再恢复存档"}
    targets = []
    for it in (meta.get("items") or []):
        p = expand_save_spec(it.get("spec", ""), game)
        if not p or _is_dangerous_save_path(p):
            return {"ok": False, "error": "这个备份的存档路径无效，无法恢复"}
        store = folder / str(it.get("store") or "")
        try:
            store_resolved = store.resolve()
            if folder.resolve() not in store_resolved.parents and store_resolved != folder.resolve():
                return {"ok": False, "error": "备份内容路径异常，已取消"}
        except Exception:
            return {"ok": False, "error": "备份内容路径异常，已取消"}
        if not store.exists():
            return {"ok": False, "error": "备份文件不完整，缺少：" + str(it.get("spec") or "")}
        targets.append({**it, "target": p, "src": store})

    pre = None
    if any(os.path.exists(t["target"]) for t in targets):
        pre_res = create_save_backup(gid, "pre_restore", game)
        if not pre_res.get("ok"):
            return {"ok": False, "error": "恢复前备份当前存档失败，已取消恢复：" + pre_res.get("error", "")}
        pre = pre_res.get("backup")

    restored = 0
    current_item = ""
    try:
        for it in targets:
            current_item = it.get("spec") or ""
            target = it["target"]
            src = it["src"]
            if os.path.exists(target):
                _remove_path_hard(target)
            os.makedirs(os.path.dirname(target), exist_ok=True)
            if it.get("kind") == "dir":
                shutil.copytree(src, target)
            else:
                shutil.copy2(src, target)
            restored += 1
    except Exception as ex:
        log("restore_save_backup error: " + traceback.format_exc())
        hint = f"，恢复前的存档快照已保留（{pre.get('id')}）" if pre else ""
        return {"ok": False, "error": f"恢复中断（{current_item}）：{ex}{hint}"}
    return {"ok": True, "restored": restored, "pre_restore": pre}


def delete_save_backup(gid, backup_id):
    backup_id = os.path.basename(str(backup_id or "").strip())
    if not re.match(r"^[0-9]{8}_[0-9]{6}_[a-z_]+_[0-9a-f]{4}$", backup_id):
        return {"ok": False, "error": "备份编号无效"}
    folder = _save_backup_root(gid) / backup_id
    if not folder.is_dir():
        return {"ok": False, "error": "找不到这个备份"}
    try:
        shutil.rmtree(folder)
    except Exception as ex:
        return {"ok": False, "error": "删除备份失败：" + str(ex)}
    return {"ok": True}


def _safe_name_part(text, default="backup"):
    s = re.sub(r'[<>:"/\\|?*\x00-\x1f]+', "_", str(text or "").strip()).strip(" .")
    return (s[:48] or default)


def _rel_files_in(folder):
    out = []
    root = Path(folder)
    if not root.is_dir():
        return out
    for p in root.rglob("*"):
        if p.is_file() and not p.is_symlink():
            out.append(os.path.relpath(str(p), str(root)))
    return out


def export_save_backup(gid, backup_id, dest_dir):
    """把一份存档备份打成 ZIP 放到用户选择的文件夹。"""
    backup_id = os.path.basename(str(backup_id or "").strip())
    if not BACKUP_ID_RE.match(backup_id):
        return {"ok": False, "error": "备份编号无效"}
    folder = _save_backup_root(gid) / backup_id
    if not folder.is_dir():
        return {"ok": False, "error": "找不到这个备份"}
    if not dest_dir or not os.path.isdir(dest_dir):
        return {"ok": False, "error": "导出文件夹不存在"}
    data = load_data()
    game = next((g for g in data.get("games", []) if g.get("id") == gid), {"name": gid})
    safe_game = _safe_name_part(game.get("name") or gid, "游戏")
    zip_path = Path(dest_dir) / f"{safe_game}_存档备份_{backup_id}.zip"
    n = 1
    while zip_path.exists():
        n += 1
        zip_path = Path(dest_dir) / f"{safe_game}_存档备份_{backup_id}_{n}.zip"
    tmp_path = zip_path.with_suffix(".zip.part")
    try:
        with zipfile.ZipFile(tmp_path, "w", zipfile.ZIP_DEFLATED, compresslevel=6) as zf:
            for root, _dirs, files in os.walk(folder):
                for fn in files:
                    full = Path(root) / fn
                    if not full.is_file():
                        continue
                    arc = os.path.relpath(str(full), str(folder)).replace("\\", "/")
                    zf.write(full, arc)
        os.replace(tmp_path, zip_path)
        return {"ok": True, "path": str(zip_path), "size": zip_path.stat().st_size}
    except Exception as ex:
        log("export_save_backup error: " + traceback.format_exc())
        try:
            if tmp_path.exists():
                tmp_path.unlink()
        except Exception:
            pass
        return {"ok": False, "error": "导出 ZIP 失败：" + str(ex)}


def _safe_extract_zip(zf, dest_dir, max_files=None, max_bytes=None):
    """安全解压：禁止绝对路径 / .. / 超过上限的条目。返回 (file_count, total_bytes) 或抛 ValueError。"""
    max_files = MAX_SAVE_BACKUP_FILES if max_files is None else max_files
    max_bytes = MAX_SAVE_BACKUP_BYTES if max_bytes is None else max_bytes
    dest_res = Path(dest_dir).resolve()
    count = 0
    total = 0
    for info in zf.infolist():
        if info.is_dir():
            continue
        raw = info.filename.replace("\\", "/")
        if raw.startswith("/") or re.match(r"^[A-Za-z]:", raw):
            raise ValueError("ZIP 里有异常的绝对路径")
        parts = [p for p in raw.split("/") if p not in ("", ".")]
        if not parts or any(p == ".." for p in parts):
            raise ValueError("ZIP 里有不安全的相对路径")
        if parts[0] == "__MACOSX":
            continue
        count += 1
        if count > max_files:
            raise ValueError("ZIP 里文件太多，超过上限")
        total += max(0, int(info.file_size or 0))
        if total > max_bytes:
            raise ValueError("解压后文件太大，超过上限")
        target = (dest_res / Path(*parts)).resolve()
        if dest_res not in target.parents:
            raise ValueError("ZIP 里有不安全路径")
        target.parent.mkdir(parents=True, exist_ok=True)
        with zf.open(info) as src, open(target, "wb") as dst:
            shutil.copyfileobj(src, dst)
    return count, total


def _store_stats(store_path):
    p = Path(store_path)
    if not p.exists():
        return None
    if p.is_file():
        return 1, p.stat().st_size
    files = [x for x in p.rglob("*") if x.is_file()]
    return len(files), sum(x.stat().st_size for x in files)


def import_save_zip(gid, zip_path):
    """导入一个 ZIP 为新的存档备份（支持管家导出的备份，也支持普通存档文件夹 ZIP）。"""
    data = load_data()
    game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
    if not game:
        return {"ok": False, "error": "游戏不存在"}
    zip_path = str(zip_path or "").strip()
    if not zip_path or not os.path.isfile(zip_path):
        return {"ok": False, "error": "ZIP 文件不存在"}
    try:
        if os.path.getsize(zip_path) > int(MAX_SAVE_BACKUP_BYTES * 1.3):
            return {"ok": False, "error": "ZIP 太大（超过 3 GB），可能不是存档备份"}
    except OSError:
        pass
    if not zipfile.is_zipfile(zip_path):
        return {"ok": False, "error": "这不是一个有效的 ZIP 文件"}
    root = _save_backup_root(gid)
    token = secrets.token_hex(3)
    tmp = root / (".tmp_import_" + token)
    final_id = datetime.now().strftime("%Y%m%d_%H%M%S") + "_imported_" + secrets.token_hex(2)
    final = root / final_id
    try:
        root.mkdir(parents=True, exist_ok=True)
        tmp.mkdir(parents=True, exist_ok=True)
        with zipfile.ZipFile(zip_path, "r") as zf:
            _safe_extract_zip(zf, tmp)
        # 有些用户会手贱把备份文件夹再套一层压缩，兼容一层目录
        extract_root = tmp
        if not (tmp / "meta.json").is_file():
            entries = [p for p in tmp.iterdir() if p.name != "__MACOSX"]
            if len(entries) == 1 and entries[0].is_dir() and (entries[0] / "meta.json").is_file():
                extract_root = entries[0]
        meta_path = extract_root / "meta.json"
        if meta_path.is_file():
            try:
                meta = json.loads(meta_path.read_text(encoding="utf-8"))
            except Exception:
                meta = None
            if not isinstance(meta, dict) or not isinstance(meta.get("items"), list) or not meta.get("items"):
                meta = None
        else:
            meta = None
        if meta:
            total_files = 0
            total_bytes = 0
            for it in meta["items"]:
                if not isinstance(it, dict):
                    return {"ok": False, "error": "备份里的 meta.json 格式不对"}
                store_rel = str(it.get("store") or "").replace("\\", "/")
                if not store_rel:
                    return {"ok": False, "error": "备份里缺少文件清单"}
                store_path = (extract_root / store_rel).resolve()
                try:
                    if extract_root.resolve() not in store_path.parents:
                        return {"ok": False, "error": "备份中的文件路径异常"}
                except Exception:
                    return {"ok": False, "error": "备份中的文件路径异常"}
                st = _store_stats(store_path)
                if st is None:
                    return {"ok": False, "error": "备份不完整，缺少：" + str(it.get("spec") or store_rel)}
                it["files"], it["bytes"] = st
                total_files += st[0]
                total_bytes += st[1]
            if total_files == 0:
                return {"ok": False, "error": "ZIP 里没有可恢复的存档文件"}
            orig_reason = str(meta.get("reason") or "manual")
            orig_text = str(meta.get("created_text") or "")
            meta.update({
                "id": final_id, "game_id": gid, "game_name": game.get("name") or "",
                "reason": "imported", "created_at": time.time(),
                "created_text": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "imported_from_reason": orig_reason, "imported_from_text": orig_text,
                "total_files": total_files, "file_count": total_files, "total_bytes": total_bytes,
            })
            if extract_root != tmp:
                os.replace(extract_root, final)
                shutil.rmtree(tmp, ignore_errors=True)
            else:
                os.replace(tmp, final)
            (final / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
        else:
            # 普通 ZIP：当作存档文件夹内容，恢复到当前游戏的第一个存档位置
            specs = [str(x).strip() for x in (game.get("save_paths") or []) if str(x).strip()]
            if not specs:
                return {"ok": False, "error": "这个 ZIP 不是管家导出的备份；请先在“存档保护”里设置这个游戏的存档位置再导入"}
            data_dir = tmp / "data" / "p0"
            data_dir.mkdir(parents=True, exist_ok=True)
            for p in list(tmp.iterdir()):
                if p.name == "data":
                    continue
                try:
                    shutil.move(str(p), str(data_dir / p.name))
                except Exception:
                    pass
            files = [x for x in data_dir.rglob("*") if x.is_file()]
            if not files:
                return {"ok": False, "error": "ZIP 里没有文件"}
            spec = specs[0]
            meta = {
                "version": 1, "id": final_id, "game_id": gid,
                "game_name": game.get("name") or "", "reason": "imported",
                "created_at": time.time(),
                "created_text": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
                "total_bytes": sum(x.stat().st_size for x in files),
                "file_count": len(files),
                "items": [{
                    "idx": 0, "spec": spec, "resolved": expand_save_spec(spec, game),
                    "kind": "dir", "store": "data/p0",
                    "files": len(files), "bytes": sum(x.stat().st_size for x in files),
                }],
                "missing": [],
            }
            (tmp / "meta.json").write_text(json.dumps(meta, ensure_ascii=False, indent=2), encoding="utf-8")
            os.replace(tmp, final)
        _prune_save_backups(gid)
        lst = list_save_backups(gid, limit=30)
        chosen = next((x for x in lst if x.get("id") == final_id), None) or meta
        return {"ok": True, "backup": chosen}
    except (zipfile.BadZipFile, ValueError) as ex:
        log("import_save_zip invalid: " + str(ex))
        shutil.rmtree(tmp, ignore_errors=True)
        return {"ok": False, "error": str(ex)}
    except Exception as ex:
        log("import_save_zip error: " + traceback.format_exc())
        shutil.rmtree(tmp, ignore_errors=True)
        return {"ok": False, "error": "导入 ZIP 失败：" + str(ex)}


def preview_save_restore(gid, backup_id):
    """恢复前预览：列出会被覆盖 / 删除 / 新增的文件数量与样例。"""
    backup_id = os.path.basename(str(backup_id or "").strip())
    if not BACKUP_ID_RE.match(backup_id):
        return {"ok": False, "error": "备份编号无效"}
    data = load_data()
    game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
    if not game:
        return {"ok": False, "error": "游戏不存在"}
    folder = _save_backup_root(gid) / backup_id
    meta = _read_backup_meta(folder)
    if not meta:
        return {"ok": False, "error": "找不到这个备份"}
    procs = process_names()
    running = game_running(game, procs)
    overwrite = []
    remove_only = []
    add = []
    targets_summary = []
    for it in (meta.get("items") or []):
        spec = it.get("spec", "")
        target = expand_save_spec(spec, game)
        if not target or _is_dangerous_save_path(target):
            return {"ok": False, "error": "这个备份的存档路径无效，无法恢复"}
        store = folder / str(it.get("store") or "")
        try:
            folder_res = folder.resolve()
            store_res = store.resolve()
            if folder_res not in store_res.parents and store_res != folder_res:
                return {"ok": False, "error": "备份内容路径异常，已取消"}
        except Exception:
            return {"ok": False, "error": "备份内容路径异常，已取消"}
        if not store.exists():
            return {"ok": False, "error": "备份文件不完整，缺少：" + spec}
        targets_summary.append({"spec": spec, "path": target})
        if it.get("kind") == "dir":
            backup_rel = {os.path.normcase(x) for x in _rel_files_in(store)}
            exist_rel = {os.path.normcase(x) for x in _rel_files_in(target)} if os.path.isdir(target) else set()
            for rel in sorted(backup_rel):
                if rel in exist_rel:
                    overwrite.append(os.path.join(target, rel))
                else:
                    add.append(os.path.join(target, rel))
            for rel in sorted(exist_rel - backup_rel):
                remove_only.append(os.path.join(target, rel))
        else:
            if os.path.exists(target):
                overwrite.append(target)
            else:
                add.append(target)
    return {
        "ok": True, "backup_id": backup_id, "running": running,
        "targets": targets_summary,
        "overwrite_count": len(overwrite), "remove_count": len(remove_only), "add_count": len(add),
        "samples": (overwrite + remove_only + add)[:24],
        "overwrite_samples": overwrite[:12],
    }


def cache_stats():
    data = load_data()
    ref_covers = set()
    ref_icons = set()
    for g in data.get("games", []):
        for fld in ("cover", "hero", "cover_custom"):
            v = str(g.get(fld) or "").strip().lower()
            if v.startswith("covers/"):
                ref_covers.add(os.path.basename(v))
        v = str(g.get("icon") or "").strip().lower()
        if v.startswith("icons/"):
            ref_icons.add(os.path.basename(v))

    def scan_dir(folder, refs):
        total_bytes = 0
        count = 0
        orphan_bytes = 0
        orphan_count = 0
        if folder.is_dir():
            for e in os.scandir(folder):
                if not e.is_file(follow_symlinks=False):
                    continue
                try:
                    sz = e.stat(follow_symlinks=False).st_size
                except OSError:
                    sz = 0
                count += 1
                total_bytes += sz
                if e.name.lower() not in refs:
                    orphan_count += 1
                    orphan_bytes += sz
        return count, total_bytes, orphan_count, orphan_bytes

    c_count, c_bytes, c_o_count, c_o_bytes = scan_dir(COVER_DIR, ref_covers)
    i_count, i_bytes, i_o_count, i_o_bytes = scan_dir(ICON_DIR, ref_icons)
    steam_cache_bytes = STEAM_CACHE_FILE.stat().st_size if STEAM_CACHE_FILE.is_file() else 0
    backup_bytes = 0
    if SAVE_BACKUP_DIR.is_dir():
        for x in SAVE_BACKUP_DIR.rglob("*"):
            try:
                if x.is_file():
                    backup_bytes += x.stat().st_size
            except OSError:
                pass
    return {
        "covers": {"count": c_count, "bytes": c_bytes, "orphan_count": c_o_count, "orphan_bytes": c_o_bytes},
        "icons": {"count": i_count, "bytes": i_bytes, "orphan_count": i_o_count, "orphan_bytes": i_o_bytes},
        "orphan_count": c_o_count + i_o_count,
        "orphan_bytes": c_o_bytes + i_o_bytes,
        "steam_cache_bytes": steam_cache_bytes,
        "save_backups_bytes": backup_bytes,
    }


def clean_cache_files():
    data = load_data()
    ref_covers = set()
    ref_icons = set()
    for g in data.get("games", []):
        for fld in ("cover", "hero", "cover_custom"):
            v = str(g.get(fld) or "").strip().lower()
            if v.startswith("covers/"):
                ref_covers.add(os.path.basename(v))
        v = str(g.get("icon") or "").strip().lower()
        if v.startswith("icons/"):
            ref_icons.add(os.path.basename(v))
    removed = 0
    freed = 0
    for folder, refs in ((COVER_DIR, ref_covers), (ICON_DIR, ref_icons)):
        if not folder.is_dir():
            continue
        for e in list(os.scandir(folder)):
            if e.is_file(follow_symlinks=False) and e.name.lower() not in refs and not e.name.lower().startswith("."):
                try:
                    sz = e.stat(follow_symlinks=False).st_size
                    os.remove(e.path)
                    removed += 1
                    freed += sz
                except OSError:
                    pass
    return {"ok": True, "removed": removed, "freed_bytes": freed, "stats": cache_stats()}


# ----------------------------------------------------------------------------
# 游戏库体检与清理
# ----------------------------------------------------------------------------
def _orphan_cache_entries(data):
    ref_covers = set()
    ref_icons = set()
    for g in data.get("games", []):
        for fld in ("cover", "hero", "cover_custom"):
            v = str(g.get(fld) or "").strip().lower()
            if v.startswith("covers/"):
                ref_covers.add(os.path.basename(v))
        v = str(g.get("icon") or "").strip().lower()
        if v.startswith("icons/"):
            ref_icons.add(os.path.basename(v))
    entries = []
    for folder, refs, label in ((COVER_DIR, ref_covers, "cover"), (ICON_DIR, ref_icons, "icon")):
        if not folder.is_dir():
            continue
        try:
            for e in os.scandir(folder):
                if not e.is_file(follow_symlinks=False):
                    continue
                if e.name.lower() in refs or e.name.lower().startswith("."):
                    continue
                try:
                    sz = e.stat(follow_symlinks=False).st_size
                except OSError:
                    sz = 0
                entries.append({"kind": label, "name": e.name, "bytes": sz})
        except OSError:
            pass
    return entries


def _dir_size_bytes(folder):
    total = 0
    if not folder.is_dir():
        return 0
    for x in folder.rglob("*"):
        try:
            if x.is_file():
                total += x.stat().st_size
        except OSError:
            pass
    return total


def _backup_size_for_gid(gid):
    if not gid:
        return 0
    return _dir_size_bytes(SAVE_BACKUP_DIR / _safe_component(gid))


def library_health():
    data = load_data()
    games = [g for g in (data.get("games") or []) if isinstance(g, dict)]
    trainers = [t for t in (data.get("trainers") or []) if isinstance(t, dict)]
    game_ids = {str(g.get("id")) for g in games}
    missing = []
    bad_saves = []
    existing_games = []
    for g in games:
        gid = str(g.get("id") or "")
        exe = str(g.get("exe") or "")
        exists = bool(exe) and os.path.isfile(exe)
        drive = os.path.splitdrive(exe)[0].upper() if exe else ""
        item = {
            "id": gid, "name": str(g.get("name") or ""),
            "exe": exe, "drive": drive,
            "size_gb": round(float(g.get("size_gb") or 0), 2),
            "status": str(g.get("status") or ""),
            "cover": str(g.get("cover") or ""),
            "has_cover_custom": bool(g.get("cover_custom")),
            "has_save": bool(g.get("save_paths")),
        }
        if exists:
            existing_games.append(g)
        else:
            missing.append(item)
        if g.get("save_paths"):
            resolved = resolve_save_paths(g)
            if resolved and not any(r.get("exists") for r in resolved):
                bad_saves.append({
                    "id": gid, "name": str(g.get("name") or ""),
                    "paths": [r.get("path") or r.get("spec") or "" for r in resolved][:4],
                    "has_save_backup": bool(list_save_backups(gid, limit=1)),
                })

    # 重复条目：exe 相同 / Steam AppID 相同 / 规范化名称相同，合并为一组
    n = len(games)
    parent = list(range(n))

    def find(x):
        while parent[x] != x:
            parent[x] = parent[parent[x]]
            x = parent[x]
        return x

    def union(a, b):
        ra, rb = find(a), find(b)
        if ra != rb:
            parent[rb] = ra

    seen_keys = {}
    for i, g in enumerate(games):
        keys = []
        exe = str(g.get("exe") or "").strip()
        if exe:
            keys.append(("exe", os.path.normcase(os.path.normpath(exe))))
        if g.get("steam_appid"):
            keys.append(("appid", str(g.get("steam_appid"))))
        nm = normalize_name(g.get("name") or "")
        if len(nm) >= 3:
            keys.append(("name", nm))
        for k in keys:
            if k in seen_keys:
                union(seen_keys[k], i)
            else:
                seen_keys[k] = i
    grouped = {}
    for i in range(n):
        grouped.setdefault(find(i), []).append(games[i])
    duplicates = []
    for members in grouped.values():
        if len(members) < 2:
            continue
        def rank(g):
            exe_ok = 1 if str(g.get("exe") or "") and os.path.isfile(str(g.get("exe") or "")) else 0
            has_cover = 1 if g.get("cover") else 0
            has_save = 1 if g.get("save_paths") else 0
            return (exe_ok, has_cover, has_save)
        members_sorted = sorted(members, key=rank, reverse=True)
        keep = members_sorted[0]
        remove = members_sorted[1:]
        same_exe = all(
            os.path.normcase(os.path.normpath(str(m.get("exe") or "")))
            == os.path.normcase(os.path.normpath(str(keep.get("exe") or "")))
            for m in remove if m.get("exe") and keep.get("exe")
        )
        any_missing = any(not (str(m.get("exe") or "") and os.path.isfile(str(m.get("exe") or ""))) for m in remove)
        duplicates.append({
            "key": str(keep.get("id") or ""),
            "reason": "exe 路径相同" if same_exe and keep.get("exe") else ("有重复且部分已失效" if any_missing else "名称或 AppID 相同"),
            "keep": {
                "id": str(keep.get("id") or ""), "name": str(keep.get("name") or ""),
                "exe": str(keep.get("exe") or ""), "drive": os.path.splitdrive(str(keep.get("exe") or ""))[0].upper(),
            },
            "remove": [
                {
                    "id": str(m.get("id") or ""), "name": str(m.get("name") or ""),
                    "exe": str(m.get("exe") or ""), "drive": os.path.splitdrive(str(m.get("exe") or ""))[0].upper(),
                    "exists": bool(str(m.get("exe") or "") and os.path.isfile(str(m.get("exe") or ""))),
                }
                for m in remove
            ],
        })

    orphan_trainers = []
    for t in trainers:
        path = str(t.get("path") or "").strip()
        issues = []
        if not path or not os.path.isfile(path):
            issues.append("修改器文件已丢失")
        gid = t.get("game_id")
        if not gid:
            issues.append("没有关联游戏")
        elif str(gid) not in game_ids:
            issues.append("关联的游戏已不存在")
        if issues:
            orphan_trainers.append({
                "id": str(t.get("id") or ""),
                "name": str(t.get("name") or os.path.basename(path) or "未命名修改器"),
                "path": path, "game_id": gid, "kind": str(t.get("kind") or "exe"),
                "issues": issues,
            })

    orphan_entries = _orphan_cache_entries(data)
    custom_orphans = [e for e in orphan_entries if "_custom" in e["name"].lower()]
    orphan_covers = {
        "count": len(orphan_entries),
        "bytes": sum(int(e.get("bytes") or 0) for e in orphan_entries),
        "samples": [f"{e['name']} ({max(1, int(e['bytes'] // 1024))} KB)" for e in orphan_entries[:8]],
        "custom_count": len(custom_orphans),
        "custom_bytes": sum(int(e.get("bytes") or 0) for e in custom_orphans),
    }

    backup_total = 0
    backup_groups = []
    orphan_backups = {"count": 0, "bytes": 0}
    if SAVE_BACKUP_DIR.is_dir():
        try:
            for e in os.scandir(SAVE_BACKUP_DIR):
                if not e.is_dir(follow_symlinks=False):
                    continue
                sz = _dir_size_bytes(Path(e.path))
                backup_total += sz
                if e.name in game_ids:
                    g = next((x for x in games if str(x.get("id")) == e.name), None)
                    backup_groups.append({
                        "game_id": e.name,
                        "name": str((g or {}).get("name") or e.name),
                        "bytes": sz,
                        "exists": e.name in {str(x.get("id")) for x in existing_games},
                    })
                else:
                    orphan_backups["count"] += 1
                    orphan_backups["bytes"] += sz
        except OSError:
            pass
    backup_groups.sort(key=lambda x: x["bytes"], reverse=True)

    drives = drive_info()
    used = {}
    for g in games:
        exe = str(g.get("exe") or "")
        drv = os.path.splitdrive(exe)[0].upper() if exe else ""
        if not drv:
            continue
        u = used.setdefault(drv, {"count": 0, "size_gb": 0.0})
        u["count"] += 1
        u["size_gb"] += float(g.get("size_gb") or 0)
    for d in drives:
        u = used.get(str(d.get("drive") or "").upper(), {"count": 0, "size_gb": 0.0})
        total = float(d.get("total_gb") or 0)
        free = float(d.get("free_gb") or 0)
        d["game_count"] = u["count"]
        d["games_gb"] = round(u["size_gb"], 1)
        d["free_pct"] = round(free / total * 100, 1) if total > 0 else 0

    suggestions = []
    drive_by_name = {str(d.get("drive") or "").upper(): d for d in drives}
    for g in existing_games:
        exe = str(g.get("exe") or "")
        from_drive = os.path.splitdrive(exe)[0].upper() if exe else ""
        size = float(g.get("size_gb") or 0)
        if not from_drive or size < 1:
            continue
        src_d = drive_by_name.get(from_drive) or {}
        from_free = float(src_d.get("free_gb") or 0)
        from_total = float(src_d.get("total_gb") or 0)
        from_pct = round(from_free / from_total * 100, 1) if from_total > 0 else 0
        # 只推荐“原盘比较紧张、目标盘明显更空”的迁移，避免把游戏从空闲盘搬到更满的盘
        if from_pct >= 35:
            continue
        targets = []
        for d in drives:
            drv = str(d.get("drive") or "").upper()
            if not drv or drv == from_drive or float(d.get("total_gb") or 0) <= 0:
                continue
            free = float(d.get("free_gb") or 0)
            margin = max(8.0, size * 0.1)
            if free - size >= margin and free >= from_free + max(5.0, size * 0.2):
                targets.append({"drive": drv, "free_gb": free, "after_free_gb": round(free - size, 1)})
        if not targets:
            continue
        targets.sort(key=lambda t: t["free_gb"], reverse=True)
        t = targets[0]
        suggestions.append({
            "id": str(g.get("id") or ""),
            "name": str(g.get("name") or ""),
            "size_gb": round(size, 1),
            "from_drive": from_drive,
            "from_free_gb": round(from_free, 1),
            "from_free_pct": from_pct,
            "to_drive": t["drive"],
            "to_free_gb": round(t["free_gb"], 1),
            "after_free_gb": t["after_free_gb"],
        })
    suggestions.sort(key=lambda s: (s["from_free_pct"], -s["size_gb"]))

    issue_count = len(missing) + len(duplicates) + len(orphan_covers.get("samples") or []) * 0
    return {
        "ok": True,
        "generated_at": int(time.time()),
        "missing": missing,
        "duplicates": duplicates,
        "bad_saves": bad_saves,
        "orphan_trainers": orphan_trainers,
        "orphan_covers": orphan_covers,
        "backups": {"total_bytes": backup_total, "groups": backup_groups, "orphan_backups": orphan_backups},
        "drives": drives,
        "migration_suggestions": suggestions[:6],
        "counts": {
            "missing": len(missing),
            "duplicates": sum(len(d.get("remove") or []) for d in duplicates),
            "bad_saves": len(bad_saves),
            "orphan_trainers": len(orphan_trainers),
            "orphan_covers": orphan_covers["count"],
            "orphan_backups": orphan_backups["count"],
        },
    }


def health_fix(action, ids=None, data=None):
    action = str(action or "").strip()
    wanted = {str(x) for x in ids} if isinstance(ids, list) and ids else set()
    if data is None:
        data = load_data()
    games = data.get("games") or []
    trainers = data.get("trainers") or []
    if action == "missing":
        removed = []
        keep = []
        for g in games:
            gid = str(g.get("id") or "")
            exe = str(g.get("exe") or "")
            if (wanted and gid in wanted) and (not exe or not os.path.isfile(exe)):
                removed.append(g)
            else:
                keep.append(g)
        if not wanted:
            removed = [g for g in games if not str(g.get("exe") or "") or not os.path.isfile(str(g.get("exe") or ""))]
            keep = [g for g in games if g not in removed]
        if not removed:
            return {"ok": True, "removed": 0, "message": "没有需要移除的失效条目"}
        rids = {str(g.get("id") or "") for g in removed}
        data["games"] = keep
        for t in trainers:
            if str(t.get("game_id") or "") in rids:
                t["game_id"] = None
        save_data(data)
        return {"ok": True, "removed": len(removed), "message": f"已从列表移除 {len(removed)} 个失效条目（没有删除硬盘文件）"}
    if action in ("duplicates", "games"):
        if not wanted:
            return {"ok": True, "removed": 0, "message": "没有选中要移除的重复条目"}
        unique_ids = {str(x.get("id") or "") for x in games}
        if not (wanted & unique_ids):
            return {"ok": True, "removed": 0, "message": "选中的条目已不存在"}
        removed = [g for g in games if str(g.get("id") or "") in wanted]
        keep = [g for g in games if str(g.get("id") or "") not in wanted]
        if len(keep) == 0 and games:
            return {"ok": False, "error": "不能把游戏库清空，至少保留一个条目"}
        data["games"] = keep
        for t in trainers:
            if str(t.get("game_id") or "") in wanted:
                t["game_id"] = None
        save_data(data)
        return {"ok": True, "removed": len(removed), "message": f"已移除 {len(removed)} 个重复条目（没有删除硬盘文件）"}
    if action == "orphan_trainers":
        if not wanted:
            return {"ok": True, "removed": 0, "message": "没有选中要清理的修改器"}
        removed = [t for t in trainers if str(t.get("id") or "") in wanted]
        if not removed:
            return {"ok": True, "removed": 0, "message": "选中的修改器已不存在"}
        data["trainers"] = [t for t in trainers if str(t.get("id") or "") not in wanted]
        save_data(data)
        return {"ok": True, "removed": len(removed), "message": f"已移除 {len(removed)} 个孤立修改器记录（没有删除修改器文件）"}
    if action in ("orphan_covers", "cache"):
        res = clean_cache_files()
        freed_mb = round(float(res.get("freed_bytes") or 0) / (1024 * 1024), 2)
        return {"ok": True, "removed": int(res.get("removed") or 0), "freed_bytes": int(res.get("freed_bytes") or 0),
                "message": f"已清理 {int(res.get('removed') or 0)} 个孤立封面/图标，释放 {freed_mb} MB"}
    if action == "orphan_backups":
        if not wanted:
            # 清理不属于任何现存游戏的备份目录
            game_ids = {str(g.get("id") or "") for g in games}
            candidates = []
            if SAVE_BACKUP_DIR.is_dir():
                candidates = [e.name for e in os.scandir(SAVE_BACKUP_DIR) if e.is_dir(follow_symlinks=False) and e.name not in game_ids]
        else:
            candidates = list(wanted)
        count = 0
        freed = 0
        for name in candidates:
            if "/" in name or "\\" in name or name in (".", ".."):
                continue
            folder = SAVE_BACKUP_DIR / _safe_component(name)
            if folder.is_dir():
                freed += _dir_size_bytes(folder)
                shutil.rmtree(folder, ignore_errors=True)
                count += 1
        if count:
            return {"ok": True, "removed": count, "freed_bytes": freed,
                    "message": f"已清理 {count} 组孤立存档备份，释放 {round(freed / (1024 * 1024), 2)} MB（游戏本体不受影响）"}
        return {"ok": True, "removed": 0, "message": "没有可清理的孤立备份"}
    return {"ok": False, "error": "未知的清理操作"}


def relocate_game_record(gid, new_exe):
    new_exe = str(new_exe or "").strip().strip('"')
    if not new_exe or not os.path.isfile(new_exe):
        return False, "请选择真实存在的游戏启动程序（.exe）"
    if not new_exe.lower().endswith(".exe"):
        return False, "请选择游戏的 .exe 启动程序"
    data = load_data()
    game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
    if not game:
        return False, "游戏不存在"
    nk = os.path.normcase(os.path.normpath(new_exe))
    for other in data.get("games", []):
        if other.get("id") == gid:
            continue
        oexe = str(other.get("exe") or "").strip()
        if oexe and os.path.normcase(os.path.normpath(oexe)) == nk:
            return False, f"这个程序已经被“{other.get('name') or '另一个游戏'}”使用了，请先处理重复条目"
    old = str(game.get("exe") or "")
    game["exe"] = new_exe
    try:
        game["run_names"] = []
    except Exception:
        pass
    save_data(data)
    return True, "启动位置已更新"


def delete_game_save_files(game):
    """按用户明确选择删除已配置的存档文件；只处理存档配置路径，不碰其他位置。"""
    removed = 0
    for r in resolve_save_paths(game):
        if not r.get("exists"):
            continue
        p = str(r.get("path") or "")
        if not p or _is_dangerous_save_path(p):
            continue
        try:
            if os.path.isdir(p) and not os.path.islink(p):
                shutil.rmtree(p)
                removed += 1
            elif os.path.isfile(p) or os.path.islink(p):
                os.remove(p)
                removed += 1
        except Exception:
            pass
    return removed


# ----------------------------------------------------------------------------
# P2：Steam 快捷方式 / 桌面快捷方式 / 开机自启 / 系统托盘
# ----------------------------------------------------------------------------
AUTOSTART_NAME = "SingleGameHub"
AUTOSTART_RUN_KEY = r"Software\Microsoft\Windows\CurrentVersion\Run"


def _register_steam_path(out, raw):
    if not raw:
        return
    try:
        s = str(raw).strip().strip('"').replace("/", os.sep)
        if not s:
            return
        p = Path(s)
        key = os.path.normcase(str(p))
        for item in out:
            if os.path.normcase(str(item)) == key:
                return
        if p.is_dir():
            out.append(p)
    except Exception:
        pass


def find_steam_root():
    """只读查找本机 Steam 根目录（注册表 + 常见安装位置）。"""
    found = []
    if sys.platform == "win32" and winreg is not None:
        for sub, val in ((r"Software\Valve\Steam", "SteamPath"), (r"Software\Valve\Steam", "InstallPath")):
            try:
                with winreg.OpenKey(winreg.HKEY_CURRENT_USER, sub, 0, winreg.KEY_READ) as k:
                    v, _ = winreg.QueryValueEx(k, val)
                    _register_steam_path(found, v)
            except Exception:
                pass
        try:
            with winreg.OpenKey(winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Valve\Steam", 0, winreg.KEY_READ) as k:
                v, _ = winreg.QueryValueEx(k, "InstallPath")
                _register_steam_path(found, v)
        except Exception:
            pass
    for env_key in ("ProgramFiles(x86)", "ProgramFiles"):
        base = os.environ.get(env_key)
        if base:
            _register_steam_path(found, os.path.join(base, "Steam"))
    for p in (r"C:\Steam", r"D:\Steam", r"E:\Steam"):
        _register_steam_path(found, p)
    return found[0] if found else None


def _steam_login_accounts(root):
    """从 Steam 根目录 loginusers.vdf 读取账号昵称和最近登录标记（只读）。"""
    out = {}
    try:
        p = Path(root) / "loginusers.vdf"
        if not p.is_file():
            return out
        text = p.read_text(encoding="utf-8", errors="ignore")
        for m in re.finditer(r'"(\d{17})"\s*\{([^}]*)\}', text):
            sid64, body = m.group(1), m.group(2)
            try:
                aid = str(int(sid64) - 76561197960265728)
            except Exception:
                continue
            pm = re.search(r'"PersonaName"\s*"([^"]*)"', body)
            am = re.search(r'"AccountName"\s*"([^"]*)"', body)
            mr = re.search(r'"MostRecent"\s*"1"', body)
            out[aid] = {
                "persona": (pm.group(1) if pm else "").strip(),
                "account": (am.group(1) if am else "").strip(),
                "most_recent": bool(mr),
            }
    except Exception:
        pass
    return out


def _steam_library_roots(root=None):
    """返回 Steam 本体目录和 libraryfolders.vdf 里登记的所有库目录。"""
    root = root or find_steam_root()
    if not root:
        return []
    roots = [Path(root)]
    try:
        lf = Path(root) / "steamapps" / "libraryfolders.vdf"
        if lf.is_file():
            text = lf.read_text(encoding="utf-8", errors="ignore")
            for m in re.finditer(r'"path"\s*"([^"]+)"', text):
                raw = m.group(1).replace("\\\\", "\\").strip()
                if raw:
                    p = Path(raw)
                    if p not in roots:
                        roots.append(p)
    except Exception:
        pass
    return roots


def _game_in_steam_library(game, roots):
    """游戏 exe 是否位于某个 Steam 库的 steamapps 目录下（由 Steam 管理安装）。"""
    exe = str(game.get("exe") or "").strip()
    if not exe or not roots:
        return False
    try:
        exe_abs = os.path.normcase(os.path.abspath(exe))
    except Exception:
        return False
    for r in roots:
        try:
            base = os.path.normcase(os.path.abspath(str(Path(r) / "steamapps")))
        except Exception:
            continue
        if exe_abs == base or exe_abs.startswith(base + os.sep):
            return True
    return False


def find_steam_shortcut_files():
    """返回本机 Steam 各账号的 shortcuts.vdf 位置（只读，不创建文件）。"""
    root = find_steam_root()
    if not root:
        return []
    ud = root / "userdata"
    accounts = _steam_login_accounts(root)
    out = []
    try:
        for d in sorted(ud.iterdir(), key=lambda x: x.name):
            if not d.is_dir() or not d.name.isdigit():
                continue
            cfg = d / "config"
            sf = cfg / "shortcuts.vdf"
            meta = accounts.get(d.name) or {}
            persona = meta.get("persona") or ""
            label = f"{persona}（Steam 账号 {d.name}）" if persona else f"Steam 账号 {d.name}"
            if meta.get("most_recent"):
                label += " · 最近登录"
            out.append({
                "user": d.name,
                "label": label,
                "persona": persona,
                "account": meta.get("account") or "",
                "most_recent": bool(meta.get("most_recent")),
                "path": str(sf),
                "exists": sf.is_file(),
            })
    except Exception:
        return []
    return out


def _steam_process_running(procs=None):
    if procs is None:
        procs = process_names()
    return "steam.exe" in procs


# ---- binary VDF（shortcuts.vdf）读写 ----

class _VdfInt(int):
    def __new__(cls, value, kind="i"):
        obj = int.__new__(cls, value)
        obj.vdf_kind = kind
        return obj


class _VdfFloat(float):
    pass


class _VdfWStr(str):
    pass


def _vdf_read_cstr(buf, pos):
    end = buf.find(b"\x00", pos)
    if end < 0:
        raise ValueError("VDF 字符串没有结束符")
    try:
        s = buf[pos:end].decode("utf-8")
    except UnicodeDecodeError:
        s = buf[pos:end].decode("gbk", errors="replace")
    return s, end + 1


def _vdf_read_wstr(buf, pos):
    i = pos
    while i + 1 < len(buf):
        if buf[i] == 0 and buf[i + 1] == 0:
            break
        i += 2
    s = buf[pos:i].decode("utf-16-le", errors="replace")
    return s, i + 2


def _vdf_read_map(buf, pos):
    d = {}
    n = len(buf)
    while pos < n:
        t = buf[pos]
        pos += 1
        if t == 0x08:
            return d, pos
        key, pos = _vdf_read_cstr(buf, pos)
        if t == 0x00:
            val, pos = _vdf_read_map(buf, pos)
        elif t == 0x01:
            val, pos = _vdf_read_cstr(buf, pos)
        elif t == 0x02:
            if pos + 4 > n:
                raise ValueError("VDF 整数不完整")
            val = _VdfInt(struct.unpack_from("<i", buf, pos)[0])
            pos += 4
        elif t == 0x03:
            if pos + 4 > n:
                raise ValueError("VDF 浮点不完整")
            val = _VdfFloat(struct.unpack_from("<f", buf, pos)[0])
            pos += 4
        elif t == 0x07:
            if pos + 8 > n:
                raise ValueError("VDF 64 位整数不完整")
            val = _VdfInt(struct.unpack_from("<Q", buf, pos)[0], "Q")
            pos += 8
        elif t == 0x0A:
            if pos + 8 > n:
                raise ValueError("VDF 64 位整数不完整")
            val = _VdfInt(struct.unpack_from("<q", buf, pos)[0], "q")
            pos += 8
        elif t == 0x05:
            val, pos = _vdf_read_wstr(buf, pos)
            val = _VdfWStr(val)
        else:
            raise ValueError("不支持的 VDF 类型 0x%02x" % t)
        d[key] = val
    raise ValueError("VDF 字典没有结束标记")


def vdf_parse(buf):
    if not buf:
        return {"shortcuts": {}}
    pos = 0
    root = {}
    n = len(buf)
    try:
        while pos < n:
            t = buf[pos]
            if t == 0x08:
                pos += 1
                continue
            pos += 1
            key, pos = _vdf_read_cstr(buf, pos)
            if t == 0x00:
                val, pos = _vdf_read_map(buf, pos)
            elif t == 0x01:
                val, pos = _vdf_read_cstr(buf, pos)
            elif t == 0x02:
                val = _VdfInt(struct.unpack_from("<i", buf, pos)[0])
                pos += 4
            elif t == 0x07:
                val = _VdfInt(struct.unpack_from("<Q", buf, pos)[0], "Q")
                pos += 8
            elif t == 0x0A:
                val = _VdfInt(struct.unpack_from("<q", buf, pos)[0], "q")
                pos += 8
            elif t == 0x03:
                val = _VdfFloat(struct.unpack_from("<f", buf, pos)[0])
                pos += 4
            elif t == 0x05:
                val, pos = _vdf_read_wstr(buf, pos)
                val = _VdfWStr(val)
            else:
                raise ValueError("不支持的 VDF 类型 0x%02x" % t)
            root[key] = val
    except Exception as e:
        raise ValueError("shortcuts.vdf 结构无法识别：%s" % e)
    if "shortcuts" not in root or not isinstance(root.get("shortcuts"), dict):
        root["shortcuts"] = {}
    return root


def _vdf_write_cstr(s, out):
    out.extend(str(s).encode("utf-8", errors="replace"))
    out.append(0)


def _vdf_write_val(val, out):
    if isinstance(val, dict):
        for k, v in val.items():
            _vdf_write_val_entry(k, v, out)
        out.append(0x08)
    elif isinstance(val, str):
        out.append(0x01)
        _vdf_write_cstr(val, out)
    elif isinstance(val, _VdfFloat):
        out.append(0x03)
        out.extend(struct.pack("<f", float(val)))
    elif isinstance(val, bool):
        out.append(0x02)
        out.extend(struct.pack("<i", 1 if val else 0))
    elif isinstance(val, int):
        kind = getattr(val, "vdf_kind", "i")
        if kind == "Q":
            out.append(0x07)
            out.extend(struct.pack("<Q", int(val) & 0xFFFFFFFFFFFFFFFF))
        elif kind == "q":
            out.append(0x0A)
            out.extend(struct.pack("<q", int(val)))
        else:
            out.append(0x02)
            iv = int(val)
            if iv < -0x80000000 or iv > 0x7FFFFFFF:
                iv = ((iv + 0x80000000) & 0xFFFFFFFF) - 0x80000000
            out.extend(struct.pack("<i", iv))
    elif isinstance(val, float):
        out.append(0x03)
        out.extend(struct.pack("<f", float(val)))
    else:
        out.append(0x01)
        _vdf_write_cstr("" if val is None else str(val), out)


def _vdf_write_val_entry(key, val, out):
    if isinstance(val, dict):
        out.append(0x00)
        _vdf_write_cstr(key, out)
        _vdf_write_val(val, out)
    else:
        tmp = bytearray()
        _vdf_write_val(val, tmp)
        out.append(tmp[0])
        _vdf_write_cstr(key, out)
        out.extend(tmp[1:])


def vdf_dumps(root):
    out = bytearray()
    for k, v in root.items():
        _vdf_write_val_entry(k, v, out)
    out.append(0x08)
    return bytes(out)


def _steam_shortcut_appid(name, exe):
    raw = (str(exe) + str(name)).encode("utf-8", errors="replace")
    u = (zlib.crc32(raw) & 0xFFFFFFFF) | 0x80000000
    return _VdfInt(u - 0x100000000 if u >= 0x80000000 else u)


def _shortcut_exe_path(raw):
    s = str(raw or "").strip().strip('"')
    if not s:
        return ""
    # Exe 可能是 "path" args 或单独路径；取引号内或 .exe 之前部分
    low = s.lower()
    idx = low.find(".exe")
    if idx >= 0:
        s = s[:idx + 4]
    return s.strip().strip('"')


def _norm_shortcut_path(p):
    try:
        return os.path.normcase(os.path.normpath(str(p)))
    except Exception:
        return str(p or "").lower()


def _game_shortcut_icon(game):
    ic = str(game.get("icon") or "").strip()
    if ic:
        p = BASE / ic
        if p.is_file():
            # .png 不能直接作为 Windows .lnk 图标，改用 app.ico 或 exe 图标
            if p.suffix.lower() in (".ico", ".exe", ".dll"):
                return str(p)
    app_ico = ICON_DIR / "app.ico"
    if app_ico.is_file():
        return str(app_ico)
    return str(game.get("exe") or "")


def _active_launch_args(game):
    profiles = game.get("profiles") or []
    active = str(game.get("active_profile_id") or "")
    for p in profiles:
        if isinstance(p, dict) and str(p.get("id") or "") == active:
            try:
                return str(_normalize_profile(p).get("args") or "")
            except Exception:
                return str(p.get("args") or "")
    return str(game.get("args") or "")


def apply_steam_shortcuts(shortcut_path, games, allow_steam_appids=None):
    """给指定 shortcuts.vdf 添加/更新非 Steam 游戏快捷方式；写入前自动备份。"""
    shortcut_path = Path(shortcut_path)
    if shortcut_path.exists():
        raw = shortcut_path.read_bytes()
        root = vdf_parse(raw)
    else:
        raw = b""
        root = {"shortcuts": {}}
    shortcuts = root.get("shortcuts")
    if not isinstance(shortcuts, dict):
        shortcuts = {}
        root["shortcuts"] = shortcuts

    # 建立现有索引
    existing_by_exe = {}
    existing_by_name = {}
    max_idx = -1
    for k, v in list(shortcuts.items()):
        if not isinstance(v, dict):
            continue
        try:
            max_idx = max(max_idx, int(str(k)))
        except Exception:
            pass
        ex = _norm_shortcut_path(_shortcut_exe_path(v.get("Exe")))
        if ex:
            existing_by_exe[ex] = k
        nm = str(v.get("AppName") or "").strip().lower()
        if nm:
            existing_by_name[nm] = k

    added = 0
    updated = 0
    skipped = 0
    for g in games:
        name = str(g.get("name") or "").strip()
        exe = str(g.get("exe") or "").strip()
        if not name or not exe or not os.path.isfile(exe):
            skipped += 1
            continue
        if g.get("steam_appid") and str(g.get("id") or "") not in (allow_steam_appids or set()):
            skipped += 1
            continue
        args = _active_launch_args(g)
        icon = _game_shortcut_icon(g)
        exe_key = _norm_shortcut_path(exe)
        key = existing_by_exe.get(exe_key) or existing_by_name.get(name.lower())
        entry = dict(shortcuts.get(key) or {}) if key is not None and isinstance(shortcuts.get(key), dict) else {}
        if key is None:
            max_idx += 1
            key = str(max_idx)
        changed_existing = isinstance(shortcuts.get(key), dict)
        entry["appid"] = _steam_shortcut_appid(name, exe)
        entry["AppName"] = name
        entry["Exe"] = f'"{exe}"'
        entry["StartDir"] = f'"{os.path.dirname(exe)}"'
        entry["icon"] = icon
        if "Icon" in entry and "icon" not in entry:
            entry["icon"] = icon
        entry["ShortcutPath"] = ""
        if args:
            entry["LaunchOptions"] = args
        else:
            entry.setdefault("LaunchOptions", "")
        entry.setdefault("IsHidden", _VdfInt(0))
        entry.setdefault("AllowDesktopConfig", _VdfInt(1))
        entry.setdefault("AllowOverlay", _VdfInt(1))
        entry.setdefault("OpenVR", _VdfInt(0))
        entry.setdefault("Devkit", _VdfInt(0))
        entry.setdefault("DevkitGameID", "")
        entry.setdefault("LastPlayTime", _VdfInt(0))
        entry.setdefault("FlatpakAppID", "")
        entry.setdefault("tags", {})
        shortcuts[key] = entry
        existing_by_exe[exe_key] = key
        existing_by_name[name.lower()] = key
        if changed_existing:
            updated += 1
        else:
            added += 1

    if not added and not updated:
        return {"ok": False, "added": 0, "updated": 0, "skipped": skipped,
                "error": "没有可生成快捷方式的游戏（需要非 Steam 且 .exe 存在）", "path": str(shortcut_path)}

    backup_path = ""
    if shortcut_path.exists():
        ts = datetime.now().strftime("%Y%m%d_%H%M%S")
        bak = shortcut_path.with_name(f"shortcuts.vdf.bak_gamehub_{ts}")
        n = 1
        while bak.exists():
            n += 1
            bak = shortcut_path.with_name(f"shortcuts.vdf.bak_gamehub_{ts}_{n}")
        shutil.copy2(shortcut_path, bak)
        backup_path = str(bak)
    shortcut_path.parent.mkdir(parents=True, exist_ok=True)
    new_bytes = vdf_dumps(root)
    tmp = shortcut_path.with_name(shortcut_path.name + ".hubtmp")
    tmp.write_bytes(new_bytes)
    os.replace(tmp, shortcut_path)
    return {
        "ok": True, "added": added, "updated": updated, "skipped": skipped,
        "total": len(shortcuts), "path": str(shortcut_path), "backup": backup_path,
    }


def shortcuts_info(data=None):
    if data is None:
        data = load_data()
    procs = process_names()
    users = find_steam_shortcut_files()
    lib_roots = _steam_library_roots() if find_steam_root() else []
    non_steam = []
    for g in data.get("games") or []:
        if not isinstance(g, dict):
            continue
        exe = str(g.get("exe") or "")
        # 真正装在 Steam 库里的游戏不用重复加；有 steam_appid 但文件在别处（学习版/搬过目录）仍算非 Steam 游戏
        if g.get("steam_appid") and (not lib_roots or _game_in_steam_library(g, lib_roots)):
            continue
        non_steam.append({
            "id": str(g.get("id") or ""),
            "name": str(g.get("name") or ""),
            "exe": exe,
            "exists": bool(exe and os.path.isfile(exe)),
            "icon": str(g.get("icon") or ""),
            "drive": os.path.splitdrive(exe)[0].rstrip(":").upper(),
            "size_gb": g.get("size_gb") or 0,
        })
    non_steam.sort(key=lambda x: (not x["exists"], x["name"].lower()))
    return {
        "steam_found": bool(find_steam_root()),
        "steam_running": _steam_process_running(procs),
        "steam_users": users,
        "non_steam_games": non_steam,
        "desktop_dir": get_desktop_dir(),
        "autostart": autostart_public(),
        "tray": tray_public(data),
    }


# ---- 桌面快捷方式 ----

def get_desktop_dir():
    if sys.platform == "win32":
        try:
            buf = ctypes.create_unicode_buffer(520)
            # CSIDL_DESKTOPDIRECTORY = 0x10
            rc = ctypes.windll.shell32.SHGetFolderPathW(None, 0x10, None, 0, buf)
            if rc == 0 and buf.value:
                return buf.value
        except Exception:
            pass
    d = Path.home() / "Desktop"
    return str(d)


def _ps_quote(s):
    return "'" + str(s).replace("'", "''") + "'"


def create_desktop_shortcut(game):
    exe = str(game.get("exe") or "").strip()
    if not exe or not os.path.isfile(exe):
        return False, "游戏启动程序不存在，无法创建快捷方式"
    name = str(game.get("name") or "游戏").strip() or "游戏"
    safe = re.sub(r'[\\/:*?"<>|\r\n]+', " ", name).strip(" .") or "游戏"
    desktop = Path(get_desktop_dir())
    try:
        desktop.mkdir(parents=True, exist_ok=True)
    except Exception:
        pass
    lnk = desktop / f"{safe}.lnk"
    args = _active_launch_args(game)
    icon = _game_shortcut_icon(game)
    desc = f"单机游戏管家 · {name}"
    ps = (
        "$ErrorActionPreference='Stop';$ProgressPreference='SilentlyContinue';"
        "$ws=New-Object -ComObject WScript.Shell;"
        f"$s=$ws.CreateShortcut({_ps_quote(str(lnk))});"
        f"$s.TargetPath={_ps_quote(exe)};"
        f"$s.WorkingDirectory={_ps_quote(os.path.dirname(exe))};"
        f"$s.Arguments={_ps_quote(args)};"
        f"$s.Description={_ps_quote(desc)};"
        f"$s.IconLocation={_ps_quote(icon + ',0')};"
        "$s.Save();"
    )
    if sys.platform != "win32":
        return False, "只有 Windows 支持创建桌面快捷方式"
    try:
        encoded = base64.b64encode(ps.encode("utf-16-le")).decode("ascii")
        r = subprocess.run(
            ["powershell.exe", "-NoProfile", "-NonInteractive", "-EncodedCommand", encoded],
            capture_output=True, timeout=20, creationflags=CREATE_NO_WINDOW,
        )
        if r.returncode != 0 or not lnk.is_file():
            try:
                raw_err = (r.stderr or b"").decode("mbcs", errors="replace")
            except Exception:
                raw_err = (r.stderr or b"").decode("utf-8", errors="replace")
            err = re.sub(r"<[^>]+>", " ", raw_err)
            err = err.replace("_x000D_", " ").replace("_x000A_", " ").replace("#< CLIXML", " ")
            err = re.sub(r"\s+", " ", err).strip()
            log(f"desktop shortcut ps failed rc={r.returncode} lnk_exists={lnk.is_file()} err={err[:500]}")
            return False, "创建桌面快捷方式失败" + ("：" + err[:160] if err else "")
    except Exception as e:
        return False, f"创建桌面快捷方式失败：{e}"
    return True, f"已在桌面创建快捷方式：{lnk.name}"


# ---- 开机自启 ----

def autostart_command():
    py = sys.executable
    try:
        if os.path.basename(py).lower() == "python.exe":
            alt = Path(py).with_name("pythonw.exe")
            if alt.is_file():
                py = str(alt)
    except Exception:
        pass
    return f'"{py}" "{Path(__file__).resolve()}" --startup'


def get_autostart():
    if sys.platform != "win32" or winreg is None:
        return False
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_RUN_KEY, 0, winreg.KEY_READ) as k:
            v, _ = winreg.QueryValueEx(k, AUTOSTART_NAME)
            return bool(str(v or "").strip())
    except FileNotFoundError:
        return False
    except Exception:
        return False


def set_autostart(enabled):
    if sys.platform != "win32" or winreg is None:
        return False, "只有 Windows 支持开机自启"
    try:
        with winreg.OpenKey(winreg.HKEY_CURRENT_USER, AUTOSTART_RUN_KEY, 0, winreg.KEY_SET_VALUE) as k:
            if enabled:
                winreg.SetValueEx(k, AUTOSTART_NAME, 0, winreg.REG_SZ, autostart_command())
            else:
                try:
                    winreg.DeleteValue(k, AUTOSTART_NAME)
                except FileNotFoundError:
                    pass
    except Exception as e:
        return False, f"设置开机自启失败：{e}"
    return True, ("已开启开机自启（登录 Windows 后静默启动）" if enabled else "已关闭开机自启")


def autostart_public():
    return {
        "supported": sys.platform == "win32",
        "enabled": get_autostart(),
        "command": autostart_command() if sys.platform == "win32" else "",
    }


# ---- 系统托盘（纯 ctypes，无需额外依赖） ----

_TRAY_LOCK = threading.Lock()
_TRAY = {"thread": None, "hwnd": None, "running": False, "error": "", "url": "", "nid": None, "icon": 0, "proc": None}


def _tray_supported():
    return sys.platform == "win32"


def tray_running():
    th = _TRAY.get("thread")
    return bool(_TRAY.get("running") and th and th.is_alive())


def tray_public(data=None):
    if data is None:
        data = load_data()
    st = data.get("settings") or {}
    return {
        "supported": _tray_supported(),
        "running": tray_running(),
        "enabled": bool(st.get("tray_enabled")),
        "error": _TRAY.get("error") or "",
    }


def _tray_show_menu(hwnd, url):
    try:
        user32 = ctypes.windll.user32
        user32.CreatePopupMenu.restype = ctypes.c_void_p
        user32.AppendMenuW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_wchar_p]
        user32.TrackPopupMenu.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_void_p, ctypes.c_void_p]
        user32.TrackPopupMenu.restype = ctypes.c_int
        user32.DestroyMenu.argtypes = [ctypes.c_void_p]
        user32.SetForegroundWindow.argtypes = [ctypes.c_void_p]
        user32.GetCursorPos.argtypes = [ctypes.POINTER(wt.POINT)]
        menu = user32.CreatePopupMenu()
        if not menu:
            return
        user32.AppendMenuW(menu, 0, 1001, "打开单机游戏管家")
        user32.AppendMenuW(menu, 0, 1002, "退出后台服务")
        pt = wt.POINT()
        user32.GetCursorPos(ctypes.byref(pt))
        user32.SetForegroundWindow(ctypes.c_void_p(hwnd))
        cmd = user32.TrackPopupMenu(menu, 0x0102, pt.x, pt.y, 0, ctypes.c_void_p(hwnd), None)  # TPM_RETURNCMD|TPM_RIGHTBUTTON
        user32.DestroyMenu(ctypes.c_void_p(menu))
        if cmd == 1001:
            try:
                webbrowser.open(url)
            except Exception:
                pass
        elif cmd == 1002:
            user32.PostMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
            user32.PostMessageW(ctypes.c_void_p(hwnd), 0x0010, 0, 0)  # WM_CLOSE
    except Exception:
        log("tray menu error: " + traceback.format_exc())


def _tray_thread(url, ready):
    try:
        user32 = ctypes.windll.user32
        shell32 = ctypes.windll.shell32
        kernel32 = ctypes.windll.kernel32
        LRESULT = ctypes.c_ssize_t
        WNDPROC = ctypes.WINFUNCTYPE(LRESULT, ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t)

        class _GUID(ctypes.Structure):
            _fields_ = [("Data1", ctypes.c_uint), ("Data2", ctypes.c_ushort), ("Data3", ctypes.c_ushort), ("Data4", ctypes.c_ubyte * 8)]

        class _NOTIFYICONDATAW(ctypes.Structure):
            _fields_ = [
                ("cbSize", ctypes.c_uint), ("hWnd", ctypes.c_void_p), ("uID", ctypes.c_uint), ("uFlags", ctypes.c_uint),
                ("uCallbackMessage", ctypes.c_uint), ("hIcon", ctypes.c_void_p), ("szTip", ctypes.c_wchar * 128),
                ("dwState", ctypes.c_uint), ("dwStateMask", ctypes.c_uint), ("szInfo", ctypes.c_wchar * 256),
                ("uVersion", ctypes.c_uint), ("szInfoTitle", ctypes.c_wchar * 64), ("dwInfoFlags", ctypes.c_uint),
                ("guidItem", _GUID), ("hBalloonIcon", ctypes.c_void_p),
            ]

        class _MSG(ctypes.Structure):
            _fields_ = [
                ("hwnd", ctypes.c_void_p), ("message", ctypes.c_uint), ("wParam", ctypes.c_size_t),
                ("lParam", ctypes.c_ssize_t), ("time", ctypes.c_uint), ("pt", wt.POINT),
            ]

        class _WNDCLASSW(ctypes.Structure):
            _fields_ = [
                ("style", ctypes.c_uint), ("lpfnWndProc", WNDPROC), ("cbClsExtra", ctypes.c_int),
                ("cbWndExtra", ctypes.c_int), ("hInstance", ctypes.c_void_p), ("hIcon", ctypes.c_void_p),
                ("hCursor", ctypes.c_void_p), ("hbrBackground", ctypes.c_void_p),
                ("lpszMenuName", ctypes.c_wchar_p), ("lpszClassName", ctypes.c_wchar_p),
            ]

        user32.DefWindowProcW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
        user32.DefWindowProcW.restype = LRESULT
        user32.CreateWindowExW.argtypes = [ctypes.c_uint, ctypes.c_wchar_p, ctypes.c_wchar_p, ctypes.c_uint,
                                           ctypes.c_int, ctypes.c_int, ctypes.c_int, ctypes.c_int,
                                           ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p, ctypes.c_void_p]
        user32.CreateWindowExW.restype = ctypes.c_void_p
        user32.DestroyWindow.argtypes = [ctypes.c_void_p]
        user32.RegisterClassW.argtypes = [ctypes.c_void_p]
        user32.RegisterClassW.restype = ctypes.c_ushort
        user32.UnregisterClassW.argtypes = [ctypes.c_wchar_p, ctypes.c_void_p]
        user32.GetMessageW.argtypes = [ctypes.POINTER(_MSG), ctypes.c_void_p, ctypes.c_uint, ctypes.c_uint]
        user32.GetMessageW.restype = ctypes.c_int
        user32.TranslateMessage.argtypes = [ctypes.POINTER(_MSG)]
        user32.DispatchMessageW.argtypes = [ctypes.POINTER(_MSG)]
        user32.DispatchMessageW.restype = LRESULT
        user32.LoadImageW.argtypes = [ctypes.c_void_p, ctypes.c_wchar_p, ctypes.c_uint, ctypes.c_int, ctypes.c_int, ctypes.c_uint]
        user32.LoadImageW.restype = ctypes.c_void_p
        user32.LoadIconW.argtypes = [ctypes.c_void_p, ctypes.c_void_p]
        user32.LoadIconW.restype = ctypes.c_void_p
        user32.DestroyIcon.argtypes = [ctypes.c_void_p]
        user32.PostMessageW.argtypes = [ctypes.c_void_p, ctypes.c_uint, ctypes.c_size_t, ctypes.c_ssize_t]
        user32.PostQuitMessage.argtypes = [ctypes.c_int]
        shell32.Shell_NotifyIconW.argtypes = [ctypes.c_uint, ctypes.c_void_p]
        shell32.Shell_NotifyIconW.restype = ctypes.c_int
        kernel32.GetModuleHandleW.argtypes = [ctypes.c_wchar_p]
        kernel32.GetModuleHandleW.restype = ctypes.c_void_p

        hinst = kernel32.GetModuleHandleW(None)
        cls_name = f"GameHubTray_{os.getpid()}_{int(time.time() * 1000)}"
        WM_TRAY = 0x8000 + 20
        hicon = 0
        ico_path = ICON_DIR / "app.ico"
        if ico_path.is_file():
            try:
                hicon = user32.LoadImageW(None, str(ico_path), 1, 0, 0, 0x00000010)  # IMAGE_ICON, LR_LOADFROMFILE
            except Exception:
                hicon = 0
        if not hicon:
            hicon = user32.LoadIconW(None, ctypes.c_void_p(32512))  # IDI_APPLICATION
        hwnd_holder = {"hwnd": None}

        def wndproc(hwnd, msg, wparam, lparam):
            try:
                if msg == WM_TRAY:
                    ev = int(lparam) & 0xFFFF
                    if ev == 0x0203:  # WM_LBUTTONDBLCLK
                        webbrowser.open(url)
                    elif ev in (0x0205, 0x007B):  # WM_RBUTTONUP / WM_CONTEXTMENU
                        _tray_show_menu(hwnd, url)
                    return 0
                if msg == 0x0010:  # WM_CLOSE
                    try:
                        nid = _TRAY.get("nid")
                        if nid is not None:
                            shell32.Shell_NotifyIconW(2, ctypes.byref(nid))  # NIM_DELETE
                    except Exception:
                        pass
                    _TRAY["running"] = False
                    user32.DestroyWindow(ctypes.c_void_p(hwnd))
                    return 0
                if msg == 0x0002:  # WM_DESTROY
                    _TRAY["hwnd"] = None
                    hwnd_holder["hwnd"] = None
                    user32.PostQuitMessage(0)
                    return 0
            except Exception:
                pass
            return user32.DefWindowProcW(ctypes.c_void_p(hwnd), msg, wparam, lparam)

        proc = WNDPROC(wndproc)
        wc = _WNDCLASSW()
        wc.lpfnWndProc = proc
        wc.hInstance = hinst
        wc.lpszClassName = cls_name
        if not user32.RegisterClassW(ctypes.byref(wc)):
            raise OSError("注册托盘窗口失败")
        hwnd = user32.CreateWindowExW(0, cls_name, "SingleGameHub Tray", 0, 0, 0, 0, 0, None, None, hinst, None)
        if not hwnd:
            user32.UnregisterClassW(cls_name, hinst)
            raise OSError("创建托盘窗口失败")
        hwnd_holder["hwnd"] = hwnd
        _TRAY["hwnd"] = hwnd
        _TRAY["proc"] = proc
        nid = _NOTIFYICONDATAW()
        nid.cbSize = ctypes.sizeof(_NOTIFYICONDATAW)
        nid.hWnd = hwnd
        nid.uID = 1
        nid.uFlags = 0x0001 | 0x0002 | 0x0004  # NIF_MESSAGE | NIF_ICON | NIF_TIP
        nid.uCallbackMessage = WM_TRAY
        nid.hIcon = hicon
        nid.szTip = "单机游戏管家"
        if not shell32.Shell_NotifyIconW(0, ctypes.byref(nid)):  # NIM_ADD
            user32.DestroyWindow(ctypes.c_void_p(hwnd))
            user32.UnregisterClassW(cls_name, hinst)
            if hicon:
                user32.DestroyIcon(ctypes.c_void_p(hicon))
            raise OSError("系统托盘不可用（Shell_NotifyIcon 失败）")
        _TRAY["nid"] = nid
        _TRAY["running"] = True
        _TRAY["error"] = ""
        ready.set()
        msg = _MSG()
        while user32.GetMessageW(ctypes.byref(msg), None, 0, 0) > 0:
            user32.TranslateMessage(ctypes.byref(msg))
            user32.DispatchMessageW(ctypes.byref(msg))
        _TRAY["running"] = False
        try:
            user32.UnregisterClassW(cls_name, hinst)
        except Exception:
            pass
        if hicon:
            try:
                user32.DestroyIcon(ctypes.c_void_p(hicon))
            except Exception:
                pass
    except Exception as e:
        _TRAY["error"] = str(e)
        _TRAY["running"] = False
        log("tray thread error: " + traceback.format_exc())
    finally:
        if not ready.is_set():
            ready.set()


def start_tray(url):
    if not _tray_supported():
        return False, "只有 Windows 支持系统托盘"
    with _TRAY_LOCK:
        if tray_running():
            return True, "托盘图标已在运行"
        th = _TRAY.get("thread")
        if th and th.is_alive():
            try:
                th.join(0.6)
            except Exception:
                pass
        _TRAY["error"] = ""
        ready = threading.Event()
        th = threading.Thread(target=_tray_thread, args=(url, ready), daemon=True, name="gamehub-tray")
        _TRAY["thread"] = th
        _TRAY["url"] = url
        th.start()
        ready.wait(2.5)
        if tray_running():
            return True, "系统托盘图标已显示"
        err = _TRAY.get("error") or "托盘启动超时"
        return False, err


def stop_tray():
    if not _tray_supported():
        return True, "已关闭"
    with _TRAY_LOCK:
        hwnd = _TRAY.get("hwnd")
        th = _TRAY.get("thread")
        if hwnd and th and th.is_alive():
            try:
                ctypes.windll.user32.PostMessageW(ctypes.c_void_p(hwnd), 0x0010, 0, 0)
            except Exception:
                pass
            try:
                th.join(1.5)
            except Exception:
                pass
        _TRAY["running"] = False
        _TRAY["hwnd"] = None
        return True, "系统托盘图标已关闭"


def export_profiles_data(gid):
    data = load_data()
    game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
    if not game:
        return None
    tmap = {t.get("id"): t for t in data.get("trainers", [])}
    profiles = []
    for p in (game.get("profiles") or []):
        if not isinstance(p, dict):
            continue
        np = _normalize_profile(p)
        refs = []
        for tid in np["trainer_ids"]:
            t = tmap.get(tid)
            if t:
                refs.append({"name": t.get("name") or "", "path": os.path.basename(str(t.get("path") or ""))})
        profiles.append({
            "name": np["name"], "args": np["args"], "run_as_admin": np["run_as_admin"],
            "trainer_delay": np["trainer_delay"], "trainer_refs": refs,
        })
    return {
        "format": "gamehub-profiles", "version": 1,
        "game": {"name": game.get("name") or "", "steam_appid": game.get("steam_appid")},
        "exported_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "profiles": profiles,
    }


def import_profiles_data(data, game, obj):
    if isinstance(obj, dict):
        raw_list = obj.get("profiles")
    elif isinstance(obj, list):
        raw_list = obj
    else:
        raw_list = None
    if not isinstance(raw_list, list):
        return {"ok": False, "error": "这不是有效的启动方案 JSON 文件"}
    profiles = []
    for idx, p in enumerate(game.get("profiles") or []):
        if isinstance(p, dict):
            np = _normalize_profile(p)
            if not np.get("id"):
                np["id"] = f"p_legacy_{idx}"
            profiles.append(np)
    existing_names = {p["name"].lower() for p in profiles}
    trainers = data.get("trainers", [])
    gid = game.get("id")
    tmap = {t.get("id"): t for t in trainers}
    added = 0
    skipped = 0
    missing_refs = 0
    for raw in raw_list:
        if not isinstance(raw, dict):
            skipped += 1
            continue
        nm = str(raw.get("name") or "").strip()[:24]
        if not nm or nm.lower() in existing_names:
            skipped += 1
            continue
        if len(profiles) >= 12:
            skipped += 1
            continue
        tids = []
        refs = raw.get("trainer_refs") if isinstance(raw.get("trainer_refs"), list) else []
        # 也兼容手写 JSON 里直接给 trainer_ids
        if isinstance(raw.get("trainer_ids"), list):
            for tid in raw.get("trainer_ids"):
                t = tmap.get(str(tid))
                if t and t.get("game_id") == gid:
                    if t["id"] not in tids:
                        tids.append(t["id"])
                else:
                    missing_refs += 1
        for ref in refs:
            ref_name = ""
            ref_base = ""
            if isinstance(ref, dict):
                ref_name = str(ref.get("name") or "").strip().lower()
                ref_base = os.path.basename(str(ref.get("path") or "").replace("\\", "/")).lower()
            elif isinstance(ref, str):
                ref_name = ref.strip().lower()
            match = None
            for t in trainers:
                tname = str(t.get("name") or "").strip().lower()
                tbase = os.path.basename(str(t.get("path") or "").replace("\\", "/")).lower()
                if (ref_base and tbase == ref_base) or (ref_name and (tname == ref_name or norm_game_name(ref_name) == norm_game_name(tname))):
                    match = t
                    break
            if match:
                if match["id"] not in tids:
                    tids.append(match["id"])
            else:
                missing_refs += 1
        np = _normalize_profile({
            "id": _new_profile_id(), "name": nm, "args": raw.get("args") or "",
            "run_as_admin": raw.get("run_as_admin"),
            "trainer_delay": raw.get("trainer_delay", 5), "trainer_ids": tids,
        })
        profiles.append(np)
        existing_names.add(nm.lower())
        added += 1
    game["profiles"] = profiles
    return {"ok": True, "added": added, "skipped": skipped, "missing_trainers": missing_refs}


# ----------------------------------------------------------------------------
# P2：多设备同步（文件夹 / WebDAV / S3）+ 方案码
# ----------------------------------------------------------------------------
SYNC_FILE_NAME = "gamehub-sync.zip"
SYNC_STATE_FILE = BASE / "sync_state.json"
SYNC_BACKUP_DIR = BASE / "sync_backups"


def _sync_defaults():
    return {
        "provider": "folder",
        "folder_path": "",
        "webdav_url": "",
        "webdav_username": "",
        "webdav_password": "",
        "s3_endpoint": "https://s3.amazonaws.com",
        "s3_region": "us-east-1",
        "s3_bucket": "",
        "s3_prefix": "gamehub",
        "s3_access_key": "",
        "s3_secret_key": "",
        "include_backups": True,
    }


def get_sync_settings(data=None):
    if data is None:
        data = load_data()
    raw = ((data.get("settings") or {}).get("sync") if isinstance(data, dict) else None) or {}
    cfg = _sync_defaults()
    if isinstance(raw, dict):
        for k in ("provider", "folder_path", "webdav_url", "webdav_username", "webdav_password",
                  "s3_endpoint", "s3_region", "s3_bucket", "s3_prefix", "s3_access_key", "s3_secret_key"):
            if k in raw and raw.get(k) is not None:
                cfg[k] = str(raw.get(k) or "").strip()
        if cfg["provider"] not in ("folder", "webdav", "s3"):
            cfg["provider"] = "folder"
        if "include_backups" in raw:
            cfg["include_backups"] = bool(raw.get("include_backups"))
        if not cfg["s3_endpoint"]:
            cfg["s3_endpoint"] = "https://s3.amazonaws.com"
        if not cfg["s3_region"]:
            cfg["s3_region"] = "us-east-1"
        if not cfg["s3_prefix"]:
            cfg["s3_prefix"] = "gamehub"
    return cfg


def _secret_hint(s):
    s = str(s or "")
    if not s:
        return ""
    if len(s) <= 8:
        return "••••"
    return s[:4] + "…" + s[-4:]


def sync_config_problem(cfg):
    p = cfg.get("provider") or "folder"
    if p == "folder":
        if not str(cfg.get("folder_path") or "").strip():
            return "请先填写同步文件夹（比如 OneDrive 里的一个文件夹）"
        return ""
    if p == "webdav":
        u = str(cfg.get("webdav_url") or "").strip()
        if not u.lower().startswith(("http://", "https://")):
            return "请填写 WebDAV 地址（http:// 或 https:// 开头）"
        return ""
    if p == "s3":
        for key, label in (("s3_endpoint", "Endpoint"), ("s3_region", "Region"), ("s3_bucket", "Bucket"),
                           ("s3_access_key", "Access Key"), ("s3_secret_key", "Secret Key")):
            if not str(cfg.get(key) or "").strip():
                return f"请填写 S3 的 {label}"
        if not str(cfg.get("s3_endpoint") or "").strip().lower().startswith(("http://", "https://")):
            return "S3 Endpoint 需要 http:// 或 https:// 开头"
        return ""
    return "不支持的同步方式"


def sync_public(data=None):
    if data is None:
        data = load_data()
    cfg = get_sync_settings(data)
    settings = data.get("settings") or {}
    problem = sync_config_problem(cfg)
    return {
        "provider": cfg["provider"],
        "folder_path": cfg["folder_path"],
        "webdav_url": cfg["webdav_url"],
        "webdav_username": cfg["webdav_username"],
        "webdav_password_set": bool(cfg["webdav_password"]),
        "webdav_password_hint": _secret_hint(cfg["webdav_password"]),
        "s3_endpoint": cfg["s3_endpoint"],
        "s3_region": cfg["s3_region"],
        "s3_bucket": cfg["s3_bucket"],
        "s3_prefix": cfg["s3_prefix"],
        "s3_access_key": cfg["s3_access_key"],
        "s3_secret_key_set": bool(cfg["s3_secret_key"]),
        "s3_secret_key_hint": _secret_hint(cfg["s3_secret_key"]),
        "include_backups": bool(cfg["include_backups"]),
        "configured": not problem,
        "problem": problem,
        "filename": SYNC_FILE_NAME,
        "device_name": str(settings.get("device_name") or socket.gethostname() or "这台电脑")[:60],
        "sync_state_file": str(SYNC_STATE_FILE),
        "sync_backup_dir": str(SYNC_BACKUP_DIR),
    }


def save_sync_settings(body):
    data = load_data()
    settings = data.setdefault("settings", {})
    old = get_sync_settings(data)
    cfg = dict(old)
    provider = str(body.get("provider") or old["provider"]).strip().lower()
    if provider not in ("folder", "webdav", "s3"):
        return False, "请选择同步方式：文件夹、WebDAV 或 S3"
    cfg["provider"] = provider
    for key in ("folder_path", "webdav_url", "webdav_username", "s3_endpoint", "s3_region",
                "s3_bucket", "s3_prefix", "s3_access_key"):
        if key in body:
            cfg[key] = str(body.get(key) or "").strip()[:1000]
    if not cfg["s3_endpoint"]:
        cfg["s3_endpoint"] = "https://s3.amazonaws.com"
    if not cfg["s3_region"]:
        cfg["s3_region"] = "us-east-1"
    if not cfg["s3_prefix"]:
        cfg["s3_prefix"] = "gamehub"
    # 密码/密钥留空表示保留原来的；支持显式清除
    pwd = str(body.get("webdav_password") or "")
    if pwd:
        cfg["webdav_password"] = pwd[:500]
    elif body.get("clear_webdav_password"):
        cfg["webdav_password"] = ""
    sec = str(body.get("s3_secret_key") or "")
    if sec:
        cfg["s3_secret_key"] = sec[:500]
    elif body.get("clear_s3_secret_key"):
        cfg["s3_secret_key"] = ""
    if "include_backups" in body:
        cfg["include_backups"] = bool(body.get("include_backups"))
    if "device_name" in body:
        dn = str(body.get("device_name") or "").strip()[:60]
        if dn:
            settings["device_name"] = dn
    settings["sync"] = cfg
    save_data(data)
    return True, "同步设置已保存"


class _SyncFolderAdapter:
    def __init__(self, folder):
        self.folder = Path(os.path.expandvars(os.path.expanduser(str(folder))))
        self.path = self.folder / SYNC_FILE_NAME

    def fetch(self):
        if not self.path.is_file():
            return None
        try:
            return self.path.read_bytes()
        except Exception as e:
            raise RuntimeError(f"读取同步文件夹失败：{e}")

    def put(self, blob):
        try:
            self.folder.mkdir(parents=True, exist_ok=True)
            tmp = self.path.with_name(self.path.name + ".hubtmp")
            tmp.write_bytes(blob)
            os.replace(tmp, self.path)
        except Exception as e:
            raise RuntimeError(f"写入同步文件夹失败：{e}")


class _SyncWebDAVAdapter:
    def __init__(self, cfg):
        self.base = str(cfg.get("webdav_url") or "").strip().rstrip("/")
        self.url = self.base + "/" + urllib.parse.quote(SYNC_FILE_NAME)
        user = str(cfg.get("webdav_username") or "")
        pwd = str(cfg.get("webdav_password") or "")
        self.auth = "Basic " + base64.b64encode(f"{user}:{pwd}".encode("utf-8")).decode("ascii") if (user or pwd) else ""

    def _request(self, method, url, data=None):
        headers = {"User-Agent": "GameHub-Sync/1.0", "Content-Type": "application/zip"}
        if self.auth:
            headers["Authorization"] = self.auth
        req = urllib.request.Request(url, data=data, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=35) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return 404, b""
            if method == "MKCOL":
                return e.code, b""
            try:
                detail = e.read()[:200].decode("utf-8", errors="replace")
            except Exception:
                detail = ""
            raise RuntimeError(f"WebDAV {method} 失败：HTTP {e.code}" + (f" {detail.strip()}" if detail.strip() else ""))
        except urllib.error.URLError as e:
            raise RuntimeError(f"WebDAV 连接失败：{e.reason}")
        except Exception as e:
            raise RuntimeError(f"WebDAV 请求失败：{e}")

    def fetch(self):
        status, data = self._request("GET", self.url)
        if status == 404 or not data:
            return None
        return data

    def put(self, blob):
        try:
            self._request("MKCOL", self.base + "/")
        except Exception:
            pass
        self._request("PUT", self.url, blob)


def _s3_encoded_key(cfg):
    prefix = str(cfg.get("s3_prefix") or "").strip().strip("/")
    return (prefix + "/" + SYNC_FILE_NAME) if prefix else SYNC_FILE_NAME


class _SyncS3Adapter:
    """兼容 AWS S3 / Cloudflare R2 / MinIO 的极简 SigV4 客户端。"""

    def __init__(self, cfg):
        self.cfg = cfg
        self.endpoint = str(cfg.get("s3_endpoint") or "").strip().rstrip("/")
        self.bucket = str(cfg.get("s3_bucket") or "").strip()
        self.region = str(cfg.get("s3_region") or "us-east-1").strip()
        self.access = str(cfg.get("s3_access_key") or "").strip()
        self.secret = str(cfg.get("s3_secret_key") or "").strip()
        self.key = _s3_encoded_key(cfg)

    def _build(self):
        parsed = urllib.parse.urlsplit(self.endpoint)
        scheme = parsed.scheme or "https"
        netloc = parsed.netloc
        base_path = parsed.path.rstrip("/")
        hostname = (parsed.hostname or "").lower()
        host = hostname + (f":{parsed.port}" if parsed.port else "")
        key_enc = urllib.parse.quote(self.key, safe="/-_.~")
        if hostname.endswith("amazonaws.com"):
            if hostname == "s3.amazonaws.com":
                host = f"{self.bucket}.s3.{self.region}.amazonaws.com" + (f":{parsed.port}" if parsed.port else "")
            elif hostname.startswith("s3."):
                host = f"{self.bucket}.{host}"
            else:
                host = f"{self.bucket}.{host}"
            path = base_path + "/" + key_enc
        else:
            bucket_enc = urllib.parse.quote(self.bucket, safe="-_.~")
            path = base_path + "/" + bucket_enc + "/" + key_enc
        url = f"{scheme}://{host}{path}"
        return url, host, path

    def _sign(self, method, url, host, path, body):
        now = datetime.utcnow()
        amz_date = now.strftime("%Y%m%dT%H%M%SZ")
        date_stamp = now.strftime("%Y%m%d")
        payload_hash = hashlib.sha256(body or b"").hexdigest()
        canonical_uri = urllib.parse.quote(path or "/", safe="/-_.~")
        canonical_headers = (
            f"host:{host}\n"
            f"x-amz-content-sha256:{payload_hash}\n"
            f"x-amz-date:{amz_date}\n"
        )
        signed_headers = "host;x-amz-content-sha256;x-amz-date"
        canonical_request = (
            f"{method}\n{canonical_uri}\n\n{canonical_headers}\n{signed_headers}\n{payload_hash}"
        )
        scope = f"{date_stamp}/{self.region}/s3/aws4_request"
        string_to_sign = (
            "AWS4-HMAC-SHA256\n" + amz_date + "\n" + scope + "\n"
            + hashlib.sha256(canonical_request.encode("utf-8")).hexdigest()
        )

        def _hmac(key, msg):
            return hmac.new(key, msg.encode("utf-8"), hashlib.sha256).digest()

        k_date = _hmac(("AWS4" + self.secret).encode("utf-8"), date_stamp)
        k_region = hmac.new(k_date, self.region.encode("utf-8"), hashlib.sha256).digest()
        k_service = hmac.new(k_region, b"s3", hashlib.sha256).digest()
        k_signing = hmac.new(k_service, b"aws4_request", hashlib.sha256).digest()
        signature = hmac.new(k_signing, string_to_sign.encode("utf-8"), hashlib.sha256).hexdigest()
        auth = (
            f"AWS4-HMAC-SHA256 Credential={self.access}/{scope}, "
            f"SignedHeaders={signed_headers}, Signature={signature}"
        )
        headers = {
            "Host": host,
            "x-amz-date": amz_date,
            "x-amz-content-sha256": payload_hash,
            "Authorization": auth,
            "Content-Type": "application/zip",
            "User-Agent": "GameHub-Sync/1.0",
        }
        return headers

    def _request(self, method, body=None):
        url, host, path = self._build()
        headers = self._sign(method, url, host, path, body)
        req = urllib.request.Request(url, data=body, method=method, headers=headers)
        try:
            with urllib.request.urlopen(req, timeout=40) as r:
                return r.status, r.read()
        except urllib.error.HTTPError as e:
            if e.code == 404:
                return 404, b""
            try:
                detail = e.read()[:300].decode("utf-8", errors="replace")
            except Exception:
                detail = ""
            raise RuntimeError(f"S3 {method} 失败：HTTP {e.code}" + (f" {detail.strip()}" if detail.strip() else ""))
        except urllib.error.URLError as e:
            raise RuntimeError(f"S3 连接失败：{e.reason}")
        except Exception as e:
            raise RuntimeError(f"S3 请求失败：{e}")

    def fetch(self):
        status, data = self._request("GET")
        if status == 404 or not data:
            return None
        return data

    def put(self, blob):
        self._request("PUT", blob)


def get_sync_adapter(cfg):
    problem = sync_config_problem(cfg)
    if problem:
        raise RuntimeError(problem)
    p = cfg.get("provider")
    if p == "folder":
        return _SyncFolderAdapter(cfg.get("folder_path"))
    if p == "webdav":
        return _SyncWebDAVAdapter(cfg)
    if p == "s3":
        return _SyncS3Adapter(cfg)
    raise RuntimeError("不支持的同步方式")


def _sync_time_str(ts):
    try:
        return datetime.fromtimestamp(float(ts)).strftime("%Y-%m-%d %H:%M:%S")
    except Exception:
        return ""


def _sync_game_key(game):
    appid = str(game.get("steam_appid") or "").strip()
    if appid:
        return "steam:" + appid
    nm = normalize_name(game.get("name") or "")
    return "name:" + (nm or str(game.get("id") or ""))


def _portable_profiles_for_game(data, game):
    tmap = {t.get("id"): t for t in (data.get("trainers") or []) if isinstance(t, dict)}
    profiles = []
    for p in (game.get("profiles") or []):
        if not isinstance(p, dict):
            continue
        np = _normalize_profile(p)
        refs = []
        for tid in np["trainer_ids"]:
            t = tmap.get(tid)
            if t:
                refs.append({"name": t.get("name") or "", "path": os.path.basename(str(t.get("path") or ""))})
        profiles.append({
            "name": np["name"], "args": np["args"], "run_as_admin": np["run_as_admin"],
            "trainer_delay": np["trainer_delay"], "trainer_refs": refs,
        })
    return profiles


def _sync_backup_index(data):
    """列出每个游戏的本机存档备份（用于写进同步包）。"""
    out = []
    total = 0
    for g in (data.get("games") or []):
        gid = str(g.get("id") or "")
        gdir = SAVE_BACKUP_DIR / _safe_component(gid)
        if not gid or not gdir.is_dir():
            continue
        ids = []
        for bdir in sorted(gdir.iterdir(), key=lambda x: x.name):
            if not bdir.is_dir():
                continue
            if any(f.is_file() for f in bdir.rglob("*")):
                ids.append(bdir.name)
        if not ids:
            continue
        out.append({
            "game_key": _sync_game_key(g),
            "game_name": str(g.get("name") or ""),
            "steam_appid": g.get("steam_appid"),
            "source_gid": gid,
            "backup_ids": ids,
        })
        total += sum(1 for b in ids for f in (gdir / b).rglob("*") if f.is_file())
    return out, total


def build_sync_package(data=None, include_backups=True):
    """生成确定性的同步 zip（配置 + 可选存档备份），返回 (bytes, info)。"""
    if data is None:
        data = load_data()
    settings = data.get("settings") or {}
    device = str(settings.get("device_name") or socket.gethostname() or "这台电脑")[:60]
    games_cfg = []
    profile_count = 0
    for g in (data.get("games") or []):
        if not isinstance(g, dict):
            continue
        profiles = _portable_profiles_for_game(data, g)
        active_name = ""
        active_id = str(g.get("active_profile_id") or "")
        for p in (g.get("profiles") or []):
            if isinstance(p, dict) and str(p.get("id") or "") == active_id:
                active_name = str(_normalize_profile(p).get("name") or "")
                break
        entry = {
            "key": _sync_game_key(g),
            "name": str(g.get("name") or ""),
            "steam_appid": g.get("steam_appid"),
            "profiles": profiles,
            "active_profile_name": active_name,
            "status": str(g.get("status") or ""),
            "rating": int(g.get("rating") or 0),
            "tags": normalize_tags(g.get("tags")),
            "series": str(g.get("series") or ""),
            "favorite": bool(g.get("favorite")),
        }
        games_cfg.append(entry)
        profile_count += len(profiles)
    saved_filters = settings.get("saved_filters") if isinstance(settings.get("saved_filters"), list) else []
    config = {
        "format": "gamehub-sync-config", "version": 1,
        "games": games_cfg, "saved_filters": saved_filters[:20],
    }
    backups_meta = []
    backup_files = []
    if include_backups:
        backups_meta, _ = _sync_backup_index(data)
        for bm in backups_meta:
            gdir = SAVE_BACKUP_DIR / _safe_component(bm["source_gid"])
            for bid in bm["backup_ids"]:
                bdir = gdir / bid
                for f in sorted(bdir.rglob("*"), key=lambda x: str(x).lower()):
                    if not f.is_file():
                        continue
                    rel = f.relative_to(bdir).as_posix()
                    arc = f"save_backups/{_safe_component(bm['source_gid'])}/{bid}/{rel}"
                    try:
                        backup_files.append((arc, f.read_bytes()))
                    except Exception:
                        pass
    config_bytes = json.dumps(config, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    content_hash = hashlib.sha256()
    content_hash.update(config_bytes)
    for arc, payload in sorted(backup_files, key=lambda x: x[0]):
        content_hash.update(arc.encode("utf-8"))
        content_hash.update(b"\x00")
        content_hash.update(hashlib.sha256(payload).digest())
    content_sha = content_hash.hexdigest()
    # 本地数据最后修改时间（不含同步本身）
    mtimes = []
    try:
        if DATA_FILE.is_file():
            mtimes.append(DATA_FILE.stat().st_mtime)
    except Exception:
        pass
    if include_backups:
        for arc, _ in backup_files:
            try:
                gid, bid = arc.split("/")[1], arc.split("/")[2]
                mtimes.append((SAVE_BACKUP_DIR / gid / bid).stat().st_mtime)
            except Exception:
                pass
    modified_ts = int(max(mtimes) if mtimes else time.time())
    backup_sets = sum(len(b.get("backup_ids") or []) for b in backups_meta)
    manifest = {
        "format": "gamehub-sync", "version": 1, "app": "单机游戏管家",
        "device": device, "exported_at": _sync_time_str(modified_ts), "exported_ts": modified_ts,
        "include_backups": bool(include_backups),
        "games_count": len(games_cfg), "profiles_count": profile_count,
        "backups_count": backup_sets,
        "backup_files": len(backup_files),
        "content_sha": content_sha,
        "backups": backups_meta,
    }
    # 固定 zip 内时间，保证同样内容得到同样 sha256
    zdt = datetime.fromtimestamp(modified_ts).timetuple()[:6]
    if zdt[0] < 1980:
        zdt = (1980, 1, 1, 0, 0, 0)

    def add(zf, arcname, payload):
        zi = zipfile.ZipInfo(arcname, date_time=zdt)
        zi.compress_type = zipfile.ZIP_DEFLATED
        zi.external_attr = 0o100644 << 16
        zf.writestr(zi, payload, compress_type=zipfile.ZIP_DEFLATED, compresslevel=6)

    buf = io.BytesIO()
    with zipfile.ZipFile(buf, "w", zipfile.ZIP_DEFLATED) as zf:
        add(zf, "manifest.json", json.dumps(manifest, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8"))
        add(zf, "config.json", config_bytes)
        for arc, payload in sorted(backup_files, key=lambda x: x[0]):
            add(zf, arc, payload)
    blob = buf.getvalue()
    info = {
        "modified_at": _sync_time_str(modified_ts),
        "modified_ts": modified_ts,
        "size_bytes": len(blob),
        "sha256": content_sha,
        "device": device,
        "include_backups": bool(include_backups),
        "counts": {
            "games": len(games_cfg), "profiles": profile_count,
            "backups": backup_sets, "backup_files": len(backup_files),
        },
    }
    return blob, info


def _parse_sync_blob(blob):
    if not blob:
        return None, None, "云端同步包为空"
    try:
        with zipfile.ZipFile(io.BytesIO(blob)) as zf:
            names = set(zf.namelist())
            if "manifest.json" not in names:
                return None, None, "云端文件不是游戏管家的同步包（缺少 manifest.json）"
            manifest = json.loads(zf.read("manifest.json").decode("utf-8"))
            if not isinstance(manifest, dict) or manifest.get("format") != "gamehub-sync":
                return None, None, "云端文件的格式不对"
            cfg = None
            if "config.json" in names:
                config = json.loads(zf.read("config.json").decode("utf-8"))
                if not isinstance(config, dict) or config.get("format") != "gamehub-sync-config":
                    return None, None, "云端同步包里的配置格式不对"
            else:
                config = {"games": [], "saved_filters": []}
            return manifest, config, ""
    except zipfile.BadZipFile:
        return None, None, "云端文件不是有效的 zip 同步包"
    except Exception as e:
        return None, None, f"读取云端同步包失败：{e}"


def _remote_info_from_blob(blob, manifest):
    return {
        "modified_at": str(manifest.get("exported_at") or ""),
        "modified_ts": manifest.get("exported_ts"),
        "size_bytes": len(blob),
        "sha256": str(manifest.get("content_sha") or hashlib.sha256(blob).hexdigest()),
        "device": str(manifest.get("device") or "另一台设备"),
        "include_backups": bool(manifest.get("include_backups")),
        "counts": {
            "games": int(manifest.get("games_count") or 0),
            "profiles": int(manifest.get("profiles_count") or 0),
            "backups": int(manifest.get("backups_count") or 0),
            "backup_files": int(manifest.get("backup_files") or 0),
        },
    }


def _load_sync_state():
    try:
        if SYNC_STATE_FILE.is_file():
            obj = json.loads(SYNC_STATE_FILE.read_text(encoding="utf-8"))
            if isinstance(obj, dict):
                return obj
    except Exception:
        pass
    return {}


def _save_sync_state(st):
    try:
        tmp = SYNC_STATE_FILE.with_name(SYNC_STATE_FILE.name + ".tmp")
        tmp.write_text(json.dumps(st, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, SYNC_STATE_FILE)
    except Exception:
        log("save sync state error: " + traceback.format_exc())


def sync_status(data=None):
    if data is None:
        data = load_data()
    cfg = get_sync_settings(data)
    pub = sync_public(data)
    cfg_eff = dict(cfg)
    cfg_eff["include_backups"] = bool(cfg.get("include_backups"))
    blob, local_info = build_sync_package(data, bool(cfg_eff["include_backups"]))
    out = {
        "ok": True, "config": pub, "local": local_info, "remote": None,
        "relation": "unconfigured", "relation_label": "未配置同步",
        "message": pub.get("problem") or "请先配置同步方式",
    }
    problem = sync_config_problem(cfg)
    if problem:
        return out
    try:
        adapter = get_sync_adapter(cfg)
        remote_blob = adapter.fetch()
    except Exception as e:
        out.update({"relation": "error", "relation_label": "连接失败", "error": str(e),
                    "message": str(e)})
        return out
    if remote_blob is None:
        out.update({"relation": "remote_empty", "relation_label": "云端还没有同步包",
                    "message": "云端文件夹里还没有同步包，可以把本地配置上传上去。"})
        return out
    manifest, config, err = _parse_sync_blob(remote_blob)
    if err:
        out.update({"relation": "error", "relation_label": "云端文件异常", "error": err, "message": err})
        return out
    remote_info = _remote_info_from_blob(remote_blob, manifest)
    out["remote"] = remote_info
    st = _load_sync_state()
    last_local = st.get("local_sha") or ""
    last_remote = st.get("remote_sha") or ""
    if local_info["sha256"] == remote_info["sha256"]:
        out.update({"relation": "same", "relation_label": "本地与云端一致",
                    "message": "本地和云端的配置与备份完全一样，不需要同步。"})
    elif last_local and last_remote:
        local_changed = local_info["sha256"] != last_local
        remote_changed = remote_info["sha256"] != last_remote
        if local_changed and remote_changed:
            out.update({"relation": "conflict", "relation_label": "两边都有新变化",
                        "message": "本地和云端都有新修改。请对比下面的修改时间和大小，明确选择保留哪一边，不会自动覆盖。"})
        elif local_changed:
            out.update({"relation": "local_newer", "relation_label": "本地有新的修改",
                        "message": "只有本地有新的修改，可以上传到云端。"})
        elif remote_changed:
            out.update({"relation": "remote_newer", "relation_label": "云端有新的修改",
                        "message": "只有云端有新的修改，可以下载到本地。"})
        else:
            out.update({"relation": "different", "relation_label": "两边内容不同",
                        "message": "本地和云端内容不同，请选择要保留的一边。"})
    else:
        out.update({"relation": "different", "relation_label": "两边内容不同",
                    "message": "本地和云端内容不同（还没在这台电脑上同步过），请先确认要保留哪一边。"})
    return out


def sync_upload(confirm_overwrite=False):
    data = load_data()
    cfg = get_sync_settings(data)
    try:
        adapter = get_sync_adapter(cfg)
    except Exception as e:
        return False, str(e), None
    blob, local_info = build_sync_package(data, bool(cfg.get("include_backups")))
    try:
        remote_blob = adapter.fetch()
    except Exception as e:
        return False, str(e), None
    if remote_blob is not None:
        r_manifest, _, _ = _parse_sync_blob(remote_blob)
        rinfo = _remote_info_from_blob(remote_blob, r_manifest) if r_manifest else None
        if rinfo is not None and rinfo.get("sha256") == local_info["sha256"]:
            _save_sync_state({"remote_sha": local_info["sha256"], "local_sha": local_info["sha256"],
                              "last_sync_at": _sync_time_str(time.time()), "last_action": "upload"})
            return True, "云端已经是最新版本，不需要重复上传", {"local": local_info, "remote": rinfo}
        if not confirm_overwrite:
            return False, "云端已经有不同的版本，确认覆盖后才能上传", {"needs_confirm": True, "local": local_info, "remote": rinfo}
    try:
        adapter.put(blob)
    except Exception as e:
        return False, str(e), None
    _save_sync_state({"remote_sha": local_info["sha256"], "local_sha": local_info["sha256"],
                      "last_sync_at": _sync_time_str(time.time()), "last_action": "upload"})
    return True, "已把本地配置上传到云端", {"local": local_info, "remote": local_info}


def _resolve_cloud_trainer_refs(data, game, raw):
    tids = []
    missing = 0
    trainers = data.get("trainers", [])
    gid = game.get("id")
    tmap = {t.get("id"): t for t in trainers}
    if isinstance(raw.get("trainer_ids"), list):
        for tid in raw.get("trainer_ids"):
            t = tmap.get(str(tid))
            if t and t.get("game_id") == gid:
                if t["id"] not in tids:
                    tids.append(t["id"])
            else:
                missing += 1
    refs = raw.get("trainer_refs") if isinstance(raw.get("trainer_refs"), list) else []
    for ref in refs:
        ref_name = ref_base = ""
        if isinstance(ref, dict):
            ref_name = str(ref.get("name") or "").strip().lower()
            ref_base = os.path.basename(str(ref.get("path") or "").replace("\\", "/")).lower()
        elif isinstance(ref, str):
            ref_name = ref.strip().lower()
        match = None
        for t in trainers:
            tname = str(t.get("name") or "").strip().lower()
            tbase = os.path.basename(str(t.get("path") or "").replace("\\", "/")).lower()
            if (ref_base and tbase == ref_base) or (ref_name and (tname == ref_name or norm_game_name(ref_name) == norm_game_name(tname))):
                match = t
                break
        if match:
            if match["id"] not in tids:
                tids.append(match["id"])
        else:
            missing += 1
    return tids, missing


def apply_cloud_profiles(game, cloud_profiles, data, replace=False):
    """把云端启动方案应用到本地游戏。
    replace=False（方案码导入）：同名覆盖、新名字新增、保留本地独有方案；
    replace=True（云端同步下载覆盖本地）：只保留云端方案，同名方案沿用本地 id。
    """
    existing = []
    for idx, p in enumerate(game.get("profiles") or []):
        if isinstance(p, dict):
            np = _normalize_profile(p)
            if not np.get("id"):
                np["id"] = f"p_legacy_{idx}"
            existing.append(np)
    old_by_name = {p["name"].strip().lower(): p for p in existing}
    if replace:
        profiles = []
        by_name = {}
    else:
        profiles = list(existing)
        by_name = dict(old_by_name)
    added = updated = skipped = missing = 0
    for raw in (cloud_profiles or []):
        if not isinstance(raw, dict):
            skipped += 1
            continue
        nm = str(raw.get("name") or "").strip()[:24]
        if not nm:
            skipped += 1
            continue
        tids, miss = _resolve_cloud_trainer_refs(data, game, raw)
        missing += miss
        low = nm.lower()
        try:
            delay = int(raw.get("trainer_delay", 5))
        except Exception:
            delay = 5
        delay = max(0, min(60, delay))
        if low in by_name:
            p = by_name[low]
            p["args"] = str(raw.get("args") or "").strip()[:500]
            p["run_as_admin"] = bool(raw.get("run_as_admin"))
            p["trainer_delay"] = delay
            p["trainer_ids"] = tids
            updated += 1
        else:
            if len(profiles) >= 12:
                skipped += 1
                continue
            old = old_by_name.get(low)
            np = _normalize_profile({
                "id": (old.get("id") if old else "") or _new_profile_id(),
                "name": nm, "args": raw.get("args") or "",
                "run_as_admin": raw.get("run_as_admin"), "trainer_delay": delay,
                "trainer_ids": tids,
            })
            profiles.append(np)
            by_name[low] = np
            added += 1
    removed = 0
    if replace:
        final = [p for p in profiles if p is not None]
        removed = max(0, len(existing) - sum(1 for p in final if p["name"].strip().lower() in old_by_name))
        profiles = final
    game["profiles"] = profiles
    return {"added": added, "updated": updated, "skipped": skipped,
            "missing_trainers": missing, "removed": removed}


def _find_local_game_for_sync(games, entry):
    appid = str(entry.get("steam_appid") or "").strip()
    if appid:
        for g in games:
            if str(g.get("steam_appid") or "").strip() == appid:
                return g
    key = str(entry.get("key") or "").strip()
    if key:
        for g in games:
            if _sync_game_key(g) == key:
                return g
    nm = normalize_name(entry.get("name") or "")
    if nm:
        for g in games:
            if normalize_name(g.get("name") or "") == nm:
                return g
    return None


def apply_sync_package(zip_bytes):
    """应用云端同步包到本地：先备份 games.json；方案/记录按匹配游戏合并；备份只新增不覆盖。"""
    manifest, config, err = _parse_sync_blob(zip_bytes)
    if err:
        return False, err, {}
    data = load_data()
    settings = data.setdefault("settings", {})
    # 先备份本机 games.json
    ts = datetime.now().strftime("%Y%m%d_%H%M%S")
    bdir = SYNC_BACKUP_DIR / ts
    n = 1
    while bdir.exists():
        n += 1
        bdir = SYNC_BACKUP_DIR / f"{ts}_{n}"
    local_backup = ""
    try:
        if DATA_FILE.is_file():
            bdir.mkdir(parents=True, exist_ok=True)
            dst = bdir / "games.json"
            shutil.copy2(DATA_FILE, dst)
            local_backup = str(bdir)
    except Exception as e:
        return False, f"备份本地配置失败，已取消下载：{e}", {}

    games = data.get("games") or []
    applied_games = 0
    profiles_added = profiles_updated = profiles_removed = 0
    missing_trainers = 0
    unmatched = []
    for entry in (config.get("games") or []):
        if not isinstance(entry, dict):
            continue
        g = _find_local_game_for_sync(games, entry)
        if not g:
            unmatched.append(str(entry.get("name") or ""))
            continue
        res = apply_cloud_profiles(g, entry.get("profiles") or [], data, replace=True)
        profiles_added += res["added"]
        profiles_updated += res["updated"]
        profiles_removed += res.get("removed", 0)
        missing_trainers += res["missing_trainers"]
        st = str(entry.get("status") or "")
        if st in ("", "playing", "completed", "onhold", "dropped"):
            g["status"] = st
        try:
            g["rating"] = max(0, min(10, int(entry.get("rating") or 0)))
        except Exception:
            g["rating"] = 0
        g["tags"] = normalize_tags(entry.get("tags"))
        g["series"] = str(entry.get("series") or "")[:60]
        if "favorite" in entry:
            g["favorite"] = bool(entry.get("favorite"))
        # 激活方案按名字匹配
        active_name = str(entry.get("active_profile_name") or "").strip().lower()
        if active_name:
            for p in g.get("profiles") or []:
                if str(p.get("name") or "").strip().lower() == active_name:
                    g["active_profile_id"] = p.get("id") or ""
                    break
        applied_games += 1
    if isinstance(config.get("saved_filters"), list):
        settings["saved_filters"] = config.get("saved_filters")[:20]

    # 恢复云端存档备份（只新增，不覆盖已有本地备份）
    backups_added = 0
    backups_skipped = 0
    try:
        with zipfile.ZipFile(io.BytesIO(zip_bytes)) as zf:
            names = set(zf.namelist())
            for bm in (manifest.get("backups") or []):
                if not isinstance(bm, dict):
                    continue
                g = _find_local_game_for_sync(games, bm)
                if not g:
                    backups_skipped += len(bm.get("backup_ids") or [])
                    continue
                local_gid = str(g.get("id") or "")
                if not local_gid:
                    continue
                src_gid = _safe_component(bm.get("source_gid") or "")
                for bid in (bm.get("backup_ids") or []):
                    bid = _safe_component(str(bid or ""))
                    if not src_gid or not bid:
                        continue
                    prefix = f"save_backups/{src_gid}/{bid}/"
                    members = sorted(n for n in names if n.startswith(prefix) and not n.endswith("/"))
                    if not members:
                        continue
                    dest_root = SAVE_BACKUP_DIR / _safe_component(local_gid)
                    dest = dest_root / bid
                    if dest.exists():
                        backups_skipped += 1
                        continue
                    wrote = False
                    for m in members:
                        rel = m[len(prefix):]
                        parts = [p for p in rel.replace("\\", "/").split("/") if p not in ("", ".")]
                        if not parts or any(p == ".." for p in parts):
                            continue
                        target = dest.joinpath(*parts)
                        try:
                            if os.path.commonpath([str(target.resolve()), str(dest.resolve())]) != str(dest.resolve()):
                                continue
                            target.parent.mkdir(parents=True, exist_ok=True)
                            target.write_bytes(zf.read(m))
                            wrote = True
                        except Exception:
                            pass
                    if wrote:
                        backups_added += 1
                    else:
                        backups_skipped += 1
    except Exception:
        log("restore cloud backups error: " + traceback.format_exc())

    save_data(data)
    summary = {
        "applied_games": applied_games,
        "profiles_added": profiles_added,
        "profiles_updated": profiles_updated,
        "profiles_removed": profiles_removed,
        "missing_trainers": missing_trainers,
        "backups_added": backups_added,
        "backups_skipped": backups_skipped,
        "unmatched": unmatched[:20],
        "local_backup": local_backup,
        "message": f"已应用云端配置：{applied_games} 款游戏、新增 {profiles_added} 套方案、更新 {profiles_updated} 套方案"
                   + (f"、恢复 {backups_added} 组存档备份" if backups_added else ""),
    }
    return True, summary["message"], summary


def sync_download(confirm_overwrite=False):
    data = load_data()
    cfg = get_sync_settings(data)
    try:
        adapter = get_sync_adapter(cfg)
        remote_blob = adapter.fetch()
    except Exception as e:
        return False, str(e), None
    if remote_blob is None:
        return False, "云端还没有同步包，请先在第一台电脑上传", None
    manifest, config, err = _parse_sync_blob(remote_blob)
    if err:
        return False, err, None
    remote_info = _remote_info_from_blob(remote_blob, manifest)
    local_blob, local_info = build_sync_package(data, bool(cfg.get("include_backups")))
    if remote_info["sha256"] == local_info["sha256"]:
        _save_sync_state({"remote_sha": remote_info["sha256"], "local_sha": local_info["sha256"],
                          "last_sync_at": _sync_time_str(time.time()), "last_action": "download"})
        return True, "本地和云端已经一致，不需要重复下载", {"remote": remote_info, "local": local_info,
                                                         "applied_games": 0, "profiles_added": 0,
                                                         "profiles_updated": 0, "backups_added": 0}
    if not confirm_overwrite:
        return False, "下载云端会覆盖本地配置（会先自动备份本机 games.json），确认后才能继续", {
            "needs_confirm": True, "local": local_info, "remote": remote_info,
        }
    ok, msg, summary = apply_sync_package(remote_blob)
    if not ok:
        return False, msg, summary
    # 应用后重新计算本地包信息，更新同步基线
    try:
        new_data = load_data()
        _, post_local = build_sync_package(new_data, bool(cfg.get("include_backups")))
        _save_sync_state({"remote_sha": remote_info["sha256"], "local_sha": post_local["sha256"],
                          "last_sync_at": _sync_time_str(time.time()), "last_action": "download"})
    except Exception:
        _save_sync_state({"remote_sha": remote_info["sha256"], "local_sha": "",
                          "last_sync_at": _sync_time_str(time.time()), "last_action": "download"})
    summary = dict(summary or {})
    summary.update({"remote": remote_info, "local": local_info})
    return True, msg, summary


# ---- 配置方案码（只含启动方案，不含存档、路径或密钥） ----

SHARE_PREFIX = "GHUB1:"


def build_share_code(data=None):
    if data is None:
        data = load_data()
    games = []
    total_profiles = 0
    for g in (data.get("games") or []):
        if not isinstance(g, dict):
            continue
        profiles = _portable_profiles_for_game(data, g)
        if not profiles:
            continue
        # 只保留方案名称/参数/管理员/延迟/修改器引用，不含路径、存档、密钥
        clean_profiles = [{
            "name": p["name"], "args": p["args"], "run_as_admin": bool(p["run_as_admin"]),
            "trainer_delay": p["trainer_delay"], "trainer_refs": p["trainer_refs"],
        } for p in profiles]
        games.append({
            "name": str(g.get("name") or ""),
            "steam_appid": g.get("steam_appid"),
            "profiles": clean_profiles,
        })
        total_profiles += len(clean_profiles)
    payload = {"format": "gamehub-share", "version": 1, "games": games}
    raw = json.dumps(payload, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode("utf-8")
    code = SHARE_PREFIX + base64.urlsafe_b64encode(zlib.compress(raw, 9)).decode("ascii").rstrip("=")
    return {
        "code": code, "games_count": len(games), "profiles_count": total_profiles,
        "size": len(code), "format": "gamehub-share",
    }


def decode_share_code(code):
    s = str(code or "").strip().replace("\r", "").replace("\n", "").replace(" ", "")
    if not s.startswith(SHARE_PREFIX):
        return None, "方案码格式不对（应该以 GHUB1: 开头）"
    body = s[len(SHARE_PREFIX):]
    if len(body) > 4_000_000:
        return None, "方案码太长，无法识别"
    try:
        pad = "=" * (-len(body) % 4)
        raw = zlib.decompress(base64.urlsafe_b64decode(body + pad))
        if len(raw) > 2_000_000:
            return None, "方案码内容过大"
        obj = json.loads(raw.decode("utf-8"))
    except Exception:
        return None, "方案码无法解析，可能复制不完整"
    if not isinstance(obj, dict) or obj.get("format") != "gamehub-share" or obj.get("version") != 1:
        return None, "这不是游戏管家的配置方案码"
    games = obj.get("games")
    if not isinstance(games, list) or len(games) > 500:
        return None, "方案码里的游戏列表不合法"
    return obj, ""


def share_code_preview(code):
    payload, err = decode_share_code(code)
    if err:
        return False, err, None
    data = load_data()
    local_games = data.get("games") or []
    games_out = []
    total_profiles = 0
    matched = 0
    for entry in payload.get("games") or []:
        if not isinstance(entry, dict):
            continue
        raw_profiles = entry.get("profiles") if isinstance(entry.get("profiles"), list) else []
        g = _find_local_game_for_sync(local_games, entry)
        names = [str(p.get("name") or "") for p in raw_profiles if isinstance(p, dict)][:12]
        total_profiles += len(names)
        if g:
            matched += 1
        games_out.append({
            "name": str(entry.get("name") or ""),
            "steam_appid": entry.get("steam_appid"),
            "profile_names": names,
            "matched": bool(g),
            "matched_name": str(g.get("name") or "") if g else "",
        })
    return True, "", {
        "games": games_out, "games_count": len(games_out),
        "profiles_count": total_profiles, "matched_count": matched,
    }


def share_code_import(code):
    payload, err = decode_share_code(code)
    if err:
        return False, err, None
    data = load_data()
    local_games = data.get("games") or []
    applied = 0
    added = updated = skipped = 0
    missing_refs = 0
    unmatched = []
    for entry in payload.get("games") or []:
        if not isinstance(entry, dict):
            continue
        g = _find_local_game_for_sync(local_games, entry)
        if not g:
            unmatched.append(str(entry.get("name") or ""))
            continue
        res = apply_cloud_profiles(g, entry.get("profiles") or [], data)
        applied += 1
        added += res["added"]
        updated += res["updated"]
        skipped += res["skipped"]
        missing_refs += res["missing_trainers"]
    if applied:
        save_data(data)
    return True, (f"已导入方案：匹配 {applied} 款游戏，新增 {added} 套，更新 {updated} 套"
                  + (f"；{len(unmatched)} 款游戏本机没有，已跳过" if unmatched else "")), {
        "applied_games": applied, "profiles_added": added, "profiles_updated": updated,
        "skipped": skipped, "missing_trainers": missing_refs, "unmatched": unmatched[:20],
    }


def detect_save_candidates(game):
    """猜几个常见存档位置，交给用户确认，不会自动写入配置。"""
    out = []
    seen = set()

    def add(path, label, prefer_spec=True):
        try:
            if not path or not os.path.exists(path) or _is_dangerous_save_path(path):
                return
            p = os.path.normpath(path)
            low = _norm_key_path(p)
            if low in seen:
                return
            seen.add(low)
            spec = p
            root = _game_root_dir(game)
            if prefer_spec and root:
                try:
                    if os.path.commonpath([low, _norm_key_path(root)]) == _norm_key_path(root):
                        rel = os.path.relpath(p, root)
                        spec = os.path.join("{game_dir}", rel)
                except Exception:
                    pass
            out.append({"spec": spec, "resolved": p, "label": label})
        except Exception:
            pass

    root = _game_root_dir(game)
    save_names = {"save", "saves", "savedata", "savegame", "savegames", "save data", "存档", "存档数据", "存檔"}
    if root and os.path.isdir(root):
        stack = [(root, 0)]
        while stack and len(out) < 4:
            d, depth = stack.pop()
            try:
                with os.scandir(d) as it:
                    for e in it:
                        if not e.is_dir(follow_symlinks=False):
                            continue
                        if e.name.lower() in save_names:
                            add(e.path, "游戏目录里的存档文件夹")
                        elif depth < 1 and e.name.lower() not in SKIP_DIR_NAMES:
                            stack.append((e.path, depth + 1))
            except OSError:
                pass

    # 太通用的 exe 名（比如 game.exe）会把一堆无关文件夹都匹配进来，跳过
    generic_queries = {
        "game", "games", "gameexe", "app", "application", "launcher", "launch",
        "start", "startup", "main", "client", "play", "player", "bin", "x64", "x86",
        "win64", "win32", "test", "demo", "setup", "install", "uninstall", "update",
        "binaries", "gamelauncher",
    }
    queries = []
    for q in (game.get("name"), Path(game.get("exe") or "").stem, clean_query_name(game.get("name") or "")):
        n = normalize_name(q)
        if n and len(n) >= 4 and n not in generic_queries and n not in queries:
            queries.append(n)

    def name_matches(dirname):
        n = normalize_name(dirname)
        if not n or n in generic_queries:
            return False
        for q in queries:
            if n == q:
                return True
            if len(q) >= 4 and (q in n or (len(n) >= 5 and n in q)):
                return True
        return False

    appdata = os.environ.get("APPDATA")
    localappdata = os.environ.get("LOCALAPPDATA")
    userprofile = os.environ.get("USERPROFILE")
    for base, label in ((appdata, "AppData 里的存档目录"), (localappdata, "LocalAppData 里的存档目录")):
        if not base or not os.path.isdir(base):
            continue
        try:
            with os.scandir(base) as it:
                for e in it:
                    if e.is_dir(follow_symlinks=False) and name_matches(e.name):
                        add(e.path, label)
        except OSError:
            pass
    if userprofile:
        for sub, depth_label in (("Documents/My Games", "我的文档里的存档"), ("Saved Games", "Saved Games 里的存档"), ("Documents", "文档文件夹里的存档")):
            base = os.path.join(userprofile, *sub.split("/"))
            if not os.path.isdir(base):
                continue
            try:
                with os.scandir(base) as it:
                    for e in it:
                        if e.is_dir(follow_symlinks=False) and name_matches(e.name):
                            add(e.path, depth_label)
            except OSError:
                pass

    # Steam userdata/<id>/<appid>（常见云存档目录）
    if IS_WINDOWS and game.get("steam_appid"):
        steam = ""
        try:
            import winreg
            with winreg.OpenKey(winreg.HKEY_CURRENT_USER, r"Software\Valve\Steam") as k:
                steam = str(winreg.QueryValueEx(k, "SteamPath")[0] or "")
        except Exception:
            steam = ""
        if steam:
            ud = Path(steam) / "userdata"
            try:
                if ud.is_dir():
                    for sub in ud.iterdir():
                        if sub.is_dir():
                            cand = sub / str(int(game.get("steam_appid")))
                            if cand.is_dir():
                                add(str(cand), "Steam 云存档目录")
            except Exception:
                pass
    return out[:8]


def _auto_save_backup_worker(gid):
    try:
        time.sleep(2.5)
        res = create_save_backup(gid, "auto_exit")
        if res.get("ok"):
            log(f"auto_exit save backup ok: {gid} -> {res['backup'].get('id')}")
        elif res.get("code") not in ("no_paths", "missing"):
            log(f"auto_exit save backup skipped: {gid} {res.get('error')}")
    except Exception:
        log("auto save backup error: " + traceback.format_exc())


# ----------------------------------------------------------------------------
# 启动方案：每个游戏多套配置（修改器 / 参数 / 管理员 / 延迟）
# ----------------------------------------------------------------------------
_PROFILE_IDS = set()


def _new_profile_id():
    for _ in range(20):
        pid = "p_" + secrets.token_hex(4)
        if pid not in _PROFILE_IDS:
            _PROFILE_IDS.add(pid)
            return pid
    return "p_" + secrets.token_hex(6)


def _normalize_profile(p):
    delay = 5
    try:
        delay = int(p.get("trainer_delay", 5))
    except Exception:
        delay = 5
    delay = max(0, min(60, delay))
    ids = []
    for tid in (p.get("trainer_ids") or []):
        s = str(tid or "").strip()
        if s and s not in ids:
            ids.append(s)
    return {
        "id": str(p.get("id") or ""),
        "name": str(p.get("name") or "未命名方案").strip()[:24] or "未命名方案",
        "args": str(p.get("args") or "").strip()[:500],
        "run_as_admin": bool(p.get("run_as_admin")),
        "trainer_delay": delay,
        "trainer_ids": ids,
    }


def normalize_tags(value):
    if isinstance(value, str):
        parts = re.split(r"[,，;；\n]+", value)
    elif isinstance(value, (list, tuple, set)):
        parts = list(value)
    else:
        parts = []
    out = []
    for p in parts:
        s = str(p or "").strip().lstrip("#").strip()
        if s and len(s) <= 24 and s not in out:
            out.append(s)
        if len(out) >= 12:
            break
    return out


def normalize_trainer(t, idx=0):
    item = dict(t or {})
    path = str(item.get("path") or "")
    item["kind"] = "ct" if path.lower().endswith(".ct") else "exe"
    for key in ("version", "source", "notes"):
        item[key] = str(item.get(key) or "").strip()[:300]
    item["tags"] = normalize_tags(item.get("tags"))
    item["favorite"] = bool(item.get("favorite"))
    item["enabled"] = bool(item.get("enabled", True))
    try:
        item["sort_order"] = int(item.get("sort_order")) if item.get("sort_order") is not None else idx
    except Exception:
        item["sort_order"] = idx
    return item


def find_cheat_engine(data=None):
    """找 Cheat Engine 主程序：优先用用户配置的路径，其次常见安装目录 / App Paths。"""
    if data is not None:
        p = str(((data.get("settings") or {}).get("cheat_engine_path")) or "").strip()
        if p and os.path.isfile(p):
            return p
    candidates = []
    if IS_WINDOWS:
        try:
            import winreg
            for hive, sub in (
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Cheat Engine.exe"),
                (winreg.HKEY_CURRENT_USER, r"SOFTWARE\Microsoft\Windows\CurrentVersion\App Paths\Cheat Engine.exe"),
                (winreg.HKEY_LOCAL_MACHINE, r"SOFTWARE\WOW6432Node\Microsoft\Windows\CurrentVersion\App Paths\Cheat Engine.exe"),
            ):
                try:
                    with winreg.OpenKey(hive, sub) as k:
                        v = str(winreg.QueryValueEx(k, "")[0] or "").strip().strip('"')
                        if v:
                            candidates.append(v)
                except Exception:
                    pass
        except Exception:
            pass
    names = (
        "cheatengine-x86_64.exe", "Cheat Engine.exe", "cheatengine-x86_64-sse4-avx2.exe",
        "cheatengine-x86_64-veh.exe", "cheatengine.exe", "cheatengine-i386.exe",
    )
    roots = [
        os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)"),
        os.environ.get("LOCALAPPDATA"), os.environ.get("USERPROFILE"),
    ]
    bases = []
    for r in roots:
        if r and os.path.isdir(r):
            bases.append(Path(r))
    local_app = os.environ.get("LOCALAPPDATA")
    if local_app:
        bases.append(Path(local_app) / "Programs")
    for b in list(bases):
        up = os.environ.get("USERPROFILE")
        if up and b == Path(up):
            bases.extend([b / "Desktop", b / "Downloads"])
    folders = []
    for b in bases:
        try:
            for p in b.iterdir():
                if p.is_dir() and "cheat" in p.name.lower() and "engine" in p.name.lower():
                    folders.append(p)
                elif p.is_file() and p.name.lower() in ("cheat engine.exe", "cheatengine-x86_64.exe"):
                    candidates.append(str(p))
        except Exception:
            pass
    for folder in folders:
        for fn in names:
            fp = folder / fn
            if fp.is_file():
                candidates.append(str(fp))
        # 有些压缩包解压后多套一层目录
        try:
            for sub in folder.iterdir():
                if sub.is_dir():
                    for fn in names:
                        fp = sub / fn
                        if fp.is_file():
                            candidates.append(str(fp))
        except Exception:
            pass
    for c in candidates:
        c = os.path.normpath(str(c).strip().strip('"'))
        if c and os.path.isfile(c) and c.lower().endswith(".exe"):
            return c
    return ""


def launch_trainer_record(tr, admin=False):
    """启动一个修改器；.ct 脚本通过 Cheat Engine 打开。返回 (ok, error)。"""
    p = str((tr or {}).get("path") or "")
    if not p or not os.path.exists(p):
        return False, "修改器文件不存在，可能被移动或删除了"
    if p.lower().endswith(".ct"):
        ce = find_cheat_engine(load_data())
        if not ce:
            return False, "还没有配置 Cheat Engine，请先在修改器页点“设置 CE”"
        ok = shell_open(ce, args=f'"{p}"', admin=admin)
        if not ok:
            return False, "系统未能启动 Cheat Engine（可能被权限拦截）"
        return True, ""
    ok = shell_open(p, admin=admin)
    if not ok:
        return False, "系统未能启动该修改器"
    return True, ""


def collect_trainer_files(folder, limit=80):
    """在文件夹里找修改器（.exe / .ct），跳过安装器、运行库和 Cheat Engine 本体。"""
    root = Path(folder)
    if not root.is_dir():
        return []
    found = []
    stack = [(root, 0)]
    while stack and len(found) < limit:
        d, depth = stack.pop()
        try:
            entries = list(os.scandir(d))
        except OSError:
            continue
        for e in sorted(entries, key=lambda x: x.name.lower(), reverse=True):
            if e.name.startswith("."):
                continue
            try:
                if e.is_dir(follow_symlinks=False):
                    if depth < 4 and e.name.lower() not in SKIP_DIR_NAMES:
                        stack.append((Path(e.path), depth + 1))
                    continue
                if not e.is_file(follow_symlinks=False):
                    continue
            except OSError:
                continue
            low = e.name.lower()
            if low.endswith(".ct"):
                found.append(e.path)
            elif low.endswith(".exe"):
                if is_helper_exe(low) or "cheatengine" in low or "rebuild" in low:
                    continue
                found.append(e.path)
            if len(found) >= limit:
                break
    return found


def register_trainers_from_dir(data, folder, source_name="", limit=60):
    """把目录里的 .exe / .ct 登记进修改器库（不移动原文件），返回新增记录列表。"""
    existing = {os.path.normcase(str(t.get("path") or "")) for t in data.get("trainers", [])}
    added = []
    next_order = 0
    for t in data.get("trainers", []):
        try:
            next_order = max(next_order, int(t.get("sort_order", 0)) + 1)
        except Exception:
            next_order += 1
    src_label = str(source_name or "").strip() or Path(folder).name
    for p in collect_trainer_files(folder):
        key = os.path.normcase(os.path.normpath(p))
        if key in existing:
            continue
        existing.add(key)
        stem = Path(p).stem
        m = re.search(r"(?i)(?:^|[\s_\-.])v?(\d+(?:\.\d+){1,3})(?=$|[\s_\-.])", stem.replace("_", " "))
        version = m.group(1) if m else ""
        gid = guess_trainer_game(stem, data.get("games", []))
        rec = normalize_trainer({
            "id": "t_" + secrets.token_hex(4),
            "name": stem,
            "path": p,
            "game_id": gid,
            "version": version,
            "source": src_label,
            "tags": [],
            "favorite": False,
            "enabled": True,
            "notes": "",
            "sort_order": next_order,
        }, next_order)
        next_order += 1
        data.setdefault("trainers", []).append(rec)
        added.append(rec)
        if len(added) >= limit:
            break
    return added


def _find_exes_recursive(folder, max_depth=5, limit=300):
    found = []
    stack = [(folder, 0)]
    while stack and len(found) < limit:
        d, depth = stack.pop()
        try:
            with os.scandir(d) as it:
                entries = list(it)
        except OSError:
            continue
        for e in entries:
            try:
                if e.is_dir(follow_symlinks=False):
                    if depth < max_depth and e.name.lower() not in SKIP_DIR_NAMES:
                        stack.append((e.path, depth + 1))
                elif e.name.lower().endswith(".exe"):
                    try:
                        sz = e.stat(follow_symlinks=False).st_size
                    except OSError:
                        sz = 0
                    found.append((e.path, e.name, sz))
            except OSError:
                continue
    return found


_RE_ACF_APPID = re.compile(r'"appid"\s+"(\d+)"')
_RE_ACF_NAME = re.compile(r'"name"\s+"([^"]*)"')
_RE_ACF_DIR = re.compile(r'"installdir"\s+"([^"]*)"')


def _parse_appmanifest(path):
    try:
        txt = Path(path).read_text(encoding="utf-8", errors="ignore")[:200000]
    except Exception:
        return None
    a = _RE_ACF_APPID.search(txt)
    di = _RE_ACF_DIR.search(txt)
    if not (a and di):
        return None
    n = _RE_ACF_NAME.search(txt)
    return {"appid": int(a.group(1)), "name": n.group(1).strip() if n else "", "installdir": di.group(1).strip()}


TRAINER_ALIASES = {
    "ac_shadows": ["assassins creed shadows", "刺客信条 影"],
    "crimson_desert": ["crimson desert", "红色沙漠"],
    "kcd2": ["kingdom come deliverance", "天国拯救"],
    "nba2k27": ["nba 2k27"],
    "hollow_knight": ["hollow knight"],
    "senrenbanka": ["senren banka"],
    "fame2": ["fame game", "名利场"],
    "xuexi": ["knowledge or know lady", "别影响我学习"],
    "chengxian": ["别影响我成仙"],
    "rebirth2": ["re2 i rise alone", "重生2"],
    "split_fiction": ["split fiction", "双影奇境"],
    "infinity_nikki": ["infinity nikki", "无限暖暖"],
}


def guess_trainer_game(trainer_name, games):
    tn = normalize_name(trainer_name)
    if not tn:
        return None
    for g in games:
        keys = [g.get("name", ""), (g.get("steam") or {}).get("name", "")]
        keys += TRAINER_ALIASES.get(g.get("id", ""), [])
        for k in keys:
            nk = normalize_name(k)
            if nk and len(nk) >= 4 and nk in tn:
                return g["id"]
    return None


def scan_all(roots, data, job_upd=None):
    """扫描磁盘，返回 {"games": [...], "trainers": [...], "dirs": n}。"""
    visited = set()
    state = {"dirs": 0}
    cand_dirs = []      # 每个包含 exe 的目录
    trainer_files = []  # 找到的修改器 exe
    steam_roots = {}    # normcase(游戏目录) -> {appid, name, installdir}

    def update_progress(phase=None):
        if job_upd:
            patch = {"dirs": state["dirs"]}
            if phase:
                patch["phase"] = phase
            job_upd(patch)

    def walk(root, max_depth):
        stack = [(root, 0)]
        while stack:
            d, depth = stack.pop()
            dn = os.path.normcase(os.path.normpath(d))
            if dn in visited:
                continue
            visited.add(dn)
            try:
                with os.scandir(d) as it:
                    entries = list(it)
            except OSError:
                continue
            state["dirs"] += 1
            if state["dirs"] % 150 == 0:
                update_progress(f"正在扫描 {d[:56]}")
            base = os.path.basename(os.path.normpath(d)).lower()
            if base == "steamapps":
                for e in entries:
                    low = e.name.lower()
                    if low.startswith("appmanifest_") and low.endswith(".acf"):
                        try:
                            if not e.is_file(follow_symlinks=False):
                                continue
                        except OSError:
                            continue
                        mf = _parse_appmanifest(e.path)
                        if not mf:
                            continue
                        gdir = os.path.normpath(os.path.join(d, "common", mf["installdir"]))
                        if os.path.isdir(gdir):
                            steam_roots[os.path.normcase(gdir)] = dict(mf, dir=gdir)

            exes = []
            subdirs = []
            file_names = set()
            for e in entries:
                nm = e.name
                low = nm.lower()
                try:
                    if e.is_dir(follow_symlinks=False):
                        subdirs.append(e)
                        continue
                except OSError:
                    continue
                file_names.add(low)
                if low.endswith(".exe"):
                    try:
                        sz = e.stat(follow_symlinks=False).st_size
                    except OSError:
                        sz = 0
                    exes.append((e.path, nm, sz))

            if exes:
                in_trainer_dir = ("修改器" in d) or ("trainer" in base)
                for p, nm, sz in exes:
                    if sz > 15000 and (in_trainer_dir or "trainer" in nm.lower()):
                        trainer_files.append(p)
                if base in COLLECT_SKIP_BASES:
                    exes = []
            if exes:
                sig = set()
                if "steam_appid.txt" in file_names:
                    sig.add("steam_appid")
                if "steam_api64.dll" in file_names or "steam_api.dll" in file_names or "steam_emu.ini" in file_names:
                    sig.add("steam_api")
                if "unityplayer.dll" in file_names:
                    sig.add("unity")
                if "gameassembly.dll" in file_names:
                    sig.add("mono")
                if any(low.endswith((".pak", ".forge", ".xp3", ".vpk", ".pck", ".rpf")) for low in file_names) or any(
                    sd.name.lower() in ("engine", "content", "data", "gamefiles") for sd in subdirs
                ):
                    sig.add("data")
                cand = [(p, nm, sz) for p, nm, sz in exes if not is_helper_exe(nm)]
                if cand:
                    cand_dirs.append({"dir": d, "exes": cand, "sig": sig})

            if depth >= max_depth:
                continue
            for sd in subdirs:
                sl = sd.name.lower()
                if sl in SKIP_DIR_NAMES or any(k in sl for k in SKIP_DIR_SUBSTRINGS):
                    continue
                sp = sd.path
                if os.path.normcase(sp).lower().startswith(HUB_DIR_LOWER):
                    continue
                if base in ("steam", "steamlibrary"):
                    if sl != "steamapps":
                        continue
                elif base == "steamapps":
                    if sl != "common":
                        continue
                elif base in ("program files", "program files (x86)"):
                    if not any(k in sl for k in PF_ALLOW):
                        continue
                stack.append((sp, depth + 1))

    for root in roots:
        r = os.path.normpath(root)
        if not os.path.isdir(r):
            continue
        # 桌面 / 下载目录只浅扫
        low = r.lower()
        max_depth = 4 if (os.path.basename(r).lower() in ("desktop", "桌面", "downloads", "下载")) else 8
        walk(r, max_depth)

    if job_upd:
        job_upd({"dirs": state["dirs"], "phase": "正在整理扫描结果…"})

    cands = {}  # key -> candidate dict

    # 1) Steam 库游戏（有 appmanifest，带 appid 与官方名）
    for sroot_key, sinfo in steam_roots.items():
        gdir = sinfo["dir"]
        sname_low = (sinfo.get("name") or "").lower()
        if any(k in sname_low for k in STEAM_NON_GAME_NAMES) or is_non_game_exe("", gdir):
            continue
        exes = _find_exes_recursive(gdir, max_depth=5)
        best = None
        for p, nm, sz in exes:
            if is_helper_exe(nm) or is_non_game_exe(nm):
                continue
            sc = exe_score(nm, sz, {"steam"}, os.path.dirname(p), [sinfo["installdir"], sinfo["name"]])
            if best is None or sc > best[0]:
                best = (sc, p, nm, sz)
        if not best:
            continue
        sc, p, nm, sz = best
        cands[sroot_key] = {
            "root": gdir, "exe": p, "exe_name": nm, "exe_size": sz, "sig": ["steam"],
            "steam_appid": sinfo["appid"], "steam_name": sinfo["name"], "source": "steam", "score": sc + 5,
        }

    steam_root_keys = list(cands.keys())

    # 2) 普通目录扫描到的 exe
    for cd in cand_dirs:
        dd = os.path.normcase(os.path.normpath(cd["dir"]))
        inside_steam = any(dd == sk or dd.startswith(sk + os.sep) for sk in steam_root_keys)
        if inside_steam:
            continue
        if os.path.normcase(cd["dir"]).lower().startswith(HUB_DIR_LOWER):
            continue
        cd["sig"] = probe_signals(cd["dir"], cd["sig"])
        context = [part for part in Path(cd["dir"]).parts[-4:]]
        best = None
        for p, nm, sz in cd["exes"]:
            if is_non_game_exe(nm, p):
                continue
            sc = exe_score(nm, sz, cd["sig"], cd["dir"], context)
            if best is None or sc > best[0]:
                best = (sc, p, nm, sz)
        if not best:
            continue
        sc, p, nm, sz = best
        root = compute_game_root(cd["dir"])
        key = os.path.normcase(os.path.normpath(root))
        prev = cands.get(key)
        if prev and prev.get("score", 0) >= sc + 2:
            continue
        cands[key] = {
            "root": root, "exe": p, "exe_name": nm, "exe_size": sz, "sig": sorted(cd["sig"]),
            "source": "folder", "score": sc,
        }

    def existing_root_of(g):
        exe = g.get("exe") or ""
        if not exe:
            return ""
        try:
            return os.path.normcase(os.path.normpath(compute_game_root(os.path.dirname(exe))))
        except Exception:
            return os.path.normcase(os.path.normpath(os.path.dirname(exe)))

    existing = {os.path.normcase(g.get("exe", "")) for g in data.get("games", []) if g.get("exe")}
    existing_roots = set()
    for g in data.get("games", []):
        exe = g.get("exe") or ""
        # 已失效的旧条目不再占着目录，避免游戏移动/重装后扫不出来
        if not exe or not os.path.isfile(exe):
            continue
        root_real = existing_root_of(g)
        if root_real:
            existing_roots.add(root_real)
            existing_roots.add(os.path.normcase(os.path.normpath(scan_anchor_root(root_real))))
    existing_trainers = {os.path.normcase(t.get("path", "")) for t in data.get("trainers", []) if t.get("path")}

    def overlaps_existing(root):
        rk = os.path.normcase(os.path.normpath(root))
        ak = os.path.normcase(os.path.normpath(scan_anchor_root(root)))
        for cand_key in (rk, ak):
            if cand_key in existing_roots:
                return True
            for er in existing_roots:
                if not er:
                    continue
                if cand_key.startswith(er + os.sep) or er.startswith(cand_key + os.sep):
                    return True
        return False

    # 同一游戏目录里的附属内容（例如主游戏目录下又扫出一个子文件夹 exe）只保留外层主候选
    drop_keys = set()
    for key, c in list(cands.items()):
        ck = os.path.normcase(os.path.normpath(scan_anchor_root(c["root"])))
        for key2, outer in list(cands.items()):
            if key2 == key or key2 in drop_keys:
                continue
            ok = os.path.normcase(os.path.normpath(scan_anchor_root(outer["root"])))
            if ok != ck and ck.startswith(ok + os.sep):
                if outer.get("source") == "steam" or outer.get("score", 0) >= c.get("score", 0):
                    drop_keys.add(key)
                    break
    for key in drop_keys:
        cands.pop(key, None)

    results = []
    for key, c in cands.items():
        if os.path.normcase(c["exe"]) in existing:
            continue
        if overlaps_existing(c["root"]):
            continue
        low = (c["root"] + " " + c["exe"]).lower()
        if is_non_game_exe(c.get("exe_name", ""), c["exe"]):
            continue
        if any(x in low for x in ("steamworks shared", "steam controller configs", "steamvr", "wallpaper engine", "wallpaper_engine", "\\hub\\")):
            continue
        try:
            size_gb = round(dir_size_bytes(c["root"]) / (1024 ** 3), 2)
        except Exception:
            size_gb = 0
        sig = set(c.get("sig") or [])
        game_sig = sig & {"steam_appid", "steam_api", "unity", "mono", "data", "archive"}
        qualifies = (
            c.get("source") == "steam"
            or bool(c.get("steam_appid"))
            or (size_gb >= 0.5 and bool(game_sig))
            or ("steam_appid" in sig)
        )
        if not qualifies:
            continue
        # 读取 steam_appid.txt（只在当前候选目录范围内向上找，避免把主游戏的 appid 继承给附带的画册/原声带）
        appid = c.get("steam_appid")
        if not appid:
            d = Path(c["exe"]).parent
            boundary = os.path.normcase(os.path.normpath(scan_anchor_root(c["root"])))
            for _ in range(4):
                dn = os.path.normcase(os.path.normpath(str(d)))
                if not (dn == boundary or dn.startswith(boundary + os.sep)):
                    break
                f = d / "steam_appid.txt"
                if f.is_file():
                    try:
                        v = f.read_text(encoding="utf-8", errors="ignore").strip()
                        if v.isdigit():
                            appid = int(v)
                            break
                    except Exception:
                        pass
                if d.parent == d:
                    break
                d = d.parent
        name = c.get("steam_name") or guess_game_name(c["exe"], c["root"])
        launch_note = None
        path_warn = path_warning_for(c["root"])
        if c.get("source") != "steam":
            try:
                note = find_launch_note_info(c["root"], preferred_exe=c["exe"], use_cache=False)
                if note.get("found"):
                    suggested = str(note.get("exe") or "")
                    if suggested and os.path.isfile(suggested) and _is_within_dir(suggested, c["root"]):
                        c["exe"] = suggested
                        name = guess_game_name(suggested, c["root"])
                    launch_note = {
                        "file_name": note.get("file_name") or "",
                        "text": (note.get("text") or "")[:300],
                        "exe_name": note.get("exe_name") or "",
                        "used": bool(note.get("exe") and os.path.normcase(note.get("exe")) == os.path.normcase(c["exe"])),
                    }
            except Exception:
                log("scan launch_note error: " + traceback.format_exc().splitlines()[-1])
        results.append({
            "exe": c["exe"],
            "root": c["root"],
            "name": name,
            "size_gb": size_gb if size_gb > 0 else None,
            "steam_appid": appid,
            "source": c.get("source", "folder"),
            "signals": sorted(sig),
            "launch_note": launch_note,
            "path_warning": path_warn,
        })

    results.sort(key=lambda x: (-(x.get("size_gb") or 0), x["name"].lower()))

    trainers_out = []
    seen_t = set()
    games_list = data.get("games", [])
    for p in trainer_files:
        npk = os.path.normcase(os.path.normpath(p))
        if npk in existing_trainers or npk in seen_t:
            continue
        seen_t.add(npk)
        stem = Path(p).stem
        trainers_out.append({"path": os.path.normpath(p), "name": stem, "guess_game_id": guess_trainer_game(stem, games_list)})
    trainers_out.sort(key=lambda x: x["name"].lower())

    if job_upd:
        job_upd({"phase": "扫描完成", "dirs": state["dirs"]})
    return {"games": results, "trainers": trainers_out, "dirs": state["dirs"]}


def run_scan_job(jid, roots):
    t0 = time.time()
    try:
        data = load_data()
        job_update(jid, phase="正在扫描磁盘…", dirs=0)
        res = scan_all(roots, data, lambda patch: job_update(jid, **patch))
        job_update(jid, status="done", phase="扫描完成", result=res, elapsed=round(time.time() - t0, 1))
    except Exception:
        log("scan job error: " + traceback.format_exc())
        job_update(jid, status="error", error="扫描失败：" + traceback.format_exc().splitlines()[-1])


# ----------------------------------------------------------------------------
# 磁盘信息 & 游戏迁移
# ----------------------------------------------------------------------------
class MigrationCancelled(Exception):
    pass


_MIGRATE_LOCK = threading.Lock()
_MIGRATE_STATE = {}
_MIGRATE_RUNTIME = {"thread": None, "cancel": None, "job_id": None}
_MIGRATE_RATE = {"t": 0.0, "moved": 0, "speed": 0.0}
_MIGRATE_LAST_PERSIST = [0.0]


def _write_migrate_file(st):
    tmp = MIGRATE_FILE.with_suffix(".json.tmp")
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(st, f, ensure_ascii=False, indent=2)
    os.replace(tmp, MIGRATE_FILE)


def _clear_migrate_file():
    try:
        if MIGRATE_FILE.exists():
            MIGRATE_FILE.unlink()
    except Exception:
        log("clear migrate file error: " + traceback.format_exc())


_HISTORY_LOCK = threading.Lock()


def _load_migration_history():
    try:
        if MIGRATION_HISTORY_FILE.is_file():
            hist = json.loads(MIGRATION_HISTORY_FILE.read_text(encoding="utf-8"))
            if isinstance(hist, list):
                return hist
    except Exception:
        log("read migration history error: " + traceback.format_exc())
    return []


def _save_migration_history(hist):
    try:
        tmp = MIGRATION_HISTORY_FILE.with_suffix(".json.tmp")
        tmp.write_text(json.dumps(hist, ensure_ascii=False, indent=2), encoding="utf-8")
        os.replace(tmp, MIGRATION_HISTORY_FILE)
    except Exception:
        log("write migration history error: " + traceback.format_exc())


def _record_migration_done(st, result):
    """迁移成功后写历史；撤销迁移成功后把原记录标成 rolled_back。"""
    with _HISTORY_LOCK:
        hist = _load_migration_history()
        now = int(time.time())
        rollback_of = st.get("rollback_of") or ""
        if rollback_of:
            for h in hist:
                if h.get("id") == rollback_of:
                    h["status"] = "rolled_back"
                    h["rolled_back_at"] = now
            _save_migration_history(hist[-100:])
            return
        game_id = st.get("game_id") or ""
        new_exe = st.get("new_exe") or ""
        if not game_id or not new_exe:
            return
        rec = {
            "id": "mh_" + secrets.token_hex(5),
            "game_id": game_id,
            "game_name": st.get("game_name") or result.get("game_name") or "",
            "old_root": (result or {}).get("old_root") or st.get("src_root") or "",
            "old_exe": st.get("old_exe") or "",
            "new_root": (result or {}).get("new_root") or st.get("dest_root") or "",
            "new_exe": new_exe,
            "mode": st.get("mode") or (result or {}).get("mode") or "copy",
            "total_bytes": int((result or {}).get("total_bytes") or st.get("total") or 0),
            "elapsed": float((result or {}).get("elapsed") or 0),
            "verified": bool((result or {}).get("verified", False)),
            "verify_summary": (result or {}).get("verify_summary") or "",
            "verify_files": int((result or {}).get("verify_files") or 0),
            "verify_hashes": int((result or {}).get("verify_hashes") or 0),
            "save_backup_id": st.get("save_backup_id") or "",
            "status": "done",
            "ts": now,
            "created_text": datetime.now().strftime("%Y-%m-%d %H:%M"),
        }
        hist.append(rec)
        _save_migration_history(hist[-100:])


def _last_migration_map(games):
    """给每款游戏找符合当前 exe 的最近一次成功迁移。"""
    hist = _load_migration_history()
    by_game = {}
    for h in hist:
        if h.get("status") != "done":
            continue
        by_game.setdefault(h.get("game_id"), []).append(h)
    out = {}
    for g in games:
        gid = g.get("id")
        exe_key = _norm_key_path(g.get("exe") or "")
        items = by_game.get(gid) or []
        items.sort(key=lambda x: float(x.get("ts") or 0), reverse=True)
        for h in items:
            if _norm_key_path(h.get("new_exe") or "") == exe_key and exe_key:
                out[gid] = {
                    "id": h.get("id"), "old_root": h.get("old_root") or "",
                    "old_exe": h.get("old_exe") or "", "new_root": h.get("new_root") or "",
                    "new_exe": h.get("new_exe") or "", "mode": h.get("mode") or "copy",
                    "ts": h.get("ts") or 0, "created_text": h.get("created_text") or "",
                    "total_bytes": h.get("total_bytes") or 0,
                    "verified": bool(h.get("verified")), "verify_summary": h.get("verify_summary") or "",
                    "save_backup_id": h.get("save_backup_id") or "",
                }
                break
    return out


def _migration_public():
    with _MIGRATE_LOCK:
        if not _MIGRATE_STATE:
            return None
        st = copy.deepcopy(_MIGRATE_STATE)
    # 已完成的结果只用于本次页面提示，过一会儿自动收起
    if st.get("status") == "done" and time.time() - float(st.get("updated_at") or 0) > 20:
        return None
    try:
        st["has_staging"] = bool(st.get("staging_root") and os.path.isdir(st["staging_root"]))
        st["committed_pending"] = bool(st.get("dest_root") and os.path.isdir(st["dest_root"]) and not st["has_staging"])
        st["resumable"] = bool(
            (st.get("src_root") and os.path.isdir(st["src_root"]))
            or st["has_staging"]
            or st["committed_pending"]
        )
    except Exception:
        st["has_staging"] = False
        st["committed_pending"] = False
        st["resumable"] = False
    return st


def _migration_running():
    with _MIGRATE_LOCK:
        return bool(_MIGRATE_STATE.get("status") == "running")


def _migration_update(force=False, **kw):
    """更新迁移状态；默认最多每秒落盘一次，关键阶段用 force=True 立刻持久化。"""
    now = time.time()
    with _MIGRATE_LOCK:
        _MIGRATE_STATE.update(kw)
        _MIGRATE_STATE["updated_at"] = now
        st = copy.deepcopy(_MIGRATE_STATE)
        persist = force or (now - _MIGRATE_LAST_PERSIST[0] >= 1.0)
        if persist and st.get("status") in ("running", "interrupted", "error"):
            _MIGRATE_LAST_PERSIST[0] = now
            try:
                _write_migrate_file(st)
            except Exception:
                log("persist migrate state error: " + traceback.format_exc())
    return st


def _migration_progress(jid, moved, total, phase=None, force=False):
    now = time.time()
    with _MIGRATE_LOCK:
        if _MIGRATE_RATE["t"] <= 0:
            _MIGRATE_RATE.update({"t": now, "moved": moved, "speed": 0.0})
        dt = now - _MIGRATE_RATE["t"]
        if dt >= 0.5:
            inst = max(0.0, (moved - _MIGRATE_RATE["moved"]) / dt)
            speed = inst if _MIGRATE_RATE["speed"] <= 0 else (_MIGRATE_RATE["speed"] * 0.65 + inst * 0.35)
            _MIGRATE_RATE.update({"t": now, "moved": moved, "speed": speed})
        speed = _MIGRATE_RATE["speed"]
        pct = min(99, int(moved * 100 / total)) if total else 0
        eta = int(max(0, total - moved) / speed) if (speed > 0 and total > moved) else None
        patch = {
            "moved": moved,
            "progress": pct,
            "speed_bps": int(speed),
            "eta_sec": eta,
        }
        if phase is not None:
            patch["phase"] = phase
        _MIGRATE_STATE.update(patch)
        _MIGRATE_STATE["updated_at"] = now
        st = copy.deepcopy(_MIGRATE_STATE)
        persist = force or (now - _MIGRATE_LAST_PERSIST[0] >= 1.0)
        if persist and st.get("status") == "running":
            _MIGRATE_LAST_PERSIST[0] = now
            try:
                _write_migrate_file(st)
            except Exception:
                log("persist migrate state error: " + traceback.format_exc())
    job_update(jid, moved=moved, total=total, progress=pct, phase=st.get("phase", ""),
               speed_bps=int(speed), eta_sec=eta)
    return st


def _migration_mark_failed(jid, message, phase=None):
    with _MIGRATE_LOCK:
        _MIGRATE_STATE.update({
            "status": "interrupted",
            "stage": "interrupted",
            "error": message or "",
            "phase": phase or "迁移中断了，原文件还在",
            "speed_bps": 0,
            "eta_sec": None,
            "updated_at": time.time(),
        })
        st = copy.deepcopy(_MIGRATE_STATE)
        try:
            _write_migrate_file(st)
        except Exception:
            log("persist migrate state error: " + traceback.format_exc())
    job_update(jid, status="error", error=message or "迁移已暂停", phase=st.get("phase", ""))


def _migration_finish_done(jid, result, elapsed):
    with _MIGRATE_LOCK:
        _MIGRATE_STATE.update({
            "status": "done",
            "stage": "done",
            "progress": 100,
            "moved": _MIGRATE_STATE.get("total") or _MIGRATE_STATE.get("moved") or 0,
            "speed_bps": 0,
            "eta_sec": None,
            "phase": "撤销完成" if _MIGRATE_STATE.get("rollback_of") else "迁移完成",
            "error": "",
            "result": result,
            "elapsed": round(elapsed, 1),
            "updated_at": time.time(),
        })
        st = copy.deepcopy(_MIGRATE_STATE)
    try:
        _record_migration_done(st, result)
    except Exception:
        log("record migration history error: " + traceback.format_exc())
    _clear_migrate_file()
    job_update(jid, status="done", progress=100, phase=st.get("phase", "迁移完成"), result=result, elapsed=round(elapsed, 1))


def _migration_cleanup_runtime():
    with _MIGRATE_LOCK:
        _MIGRATE_RUNTIME.update({"thread": None, "cancel": None, "job_id": None})


def recover_migrate_state():
    """服务启动时检查上次是否异常退出；保留现场，供页面继续或清理。"""
    if not MIGRATE_FILE.exists():
        return
    try:
        with open(MIGRATE_FILE, "r", encoding="utf-8") as f:
            st = json.load(f)
    except Exception:
        log("recover migrate state read error: " + traceback.format_exc())
        _clear_migrate_file()
        return
    if not isinstance(st, dict) or not st.get("game_id"):
        _clear_migrate_file()
        return
    status = st.get("status")
    if status == "running":
        st["status"] = "interrupted"
        st["stage"] = "interrupted"
        st["error"] = st.get("error") or ""
        staging = st.get("staging_root") or ""
        dest = st.get("dest_root") or ""
        src = st.get("src_root") or ""
        if os.path.isdir(dest) and not os.path.isdir(staging):
            st["phase"] = "上次迁移已完成文件搬运，等待收尾"
        elif os.path.isdir(staging):
            st["phase"] = "上次迁移被意外中断，已复制一部分，原文件还在"
        elif os.path.isdir(src):
            st["phase"] = "上次迁移被意外中断，原文件还在"
        else:
            st["phase"] = "上次迁移被意外中断，找不到原文件"
        st["speed_bps"] = 0
        st["eta_sec"] = None
        st["updated_at"] = time.time()
        try:
            with _MIGRATE_LOCK:
                _MIGRATE_STATE.clear()
                _MIGRATE_STATE.update(st)
            _write_migrate_file(st)
        except Exception:
            log("recover migrate state write error: " + traceback.format_exc())
    elif status in ("interrupted", "error"):
        with _MIGRATE_LOCK:
            _MIGRATE_STATE.clear()
            _MIGRATE_STATE.update(st)
    else:
        _clear_migrate_file()


def drive_info():
    out = []
    for d in fixed_drives():
        try:
            u = shutil.disk_usage(d)
            out.append({
                "root": d, "drive": d.rstrip("\\"),
                "total_gb": round(u.total / (1024 ** 3), 1),
                "free_gb": round(u.free / (1024 ** 3), 1),
            })
        except Exception:
            out.append({"root": d, "drive": d.rstrip("\\"), "total_gb": 0, "free_gb": 0})
    return out


def _is_forbidden_move_root(root):
    """系统目录、Program Files、用户目录等不允许自动迁移。"""
    low = os.path.normcase(os.path.normpath(root)).lower()
    _, rest = os.path.splitdrive(low)
    rest = rest.strip("\\")
    if not rest:
        return True
    first = rest.split("\\")[0]
    if first in ("windows", "program files", "program files (x86)", "programdata", "users", "$recycle.bin"):
        return True
    if os.path.normcase(str(BASE)).startswith(low + os.sep):
        return True
    return False


def sanitize_subdir(s):
    parts = [p for p in re.split(r"[\\/]+", str(s or "").strip()) if p not in ("", ".", "..")]
    if len(parts) > 4:
        return None
    for p in parts:
        if re.search(r'[<>:"|?*]', p):
            return None
    return parts


def _migration_snapshot():
    with _MIGRATE_LOCK:
        return copy.deepcopy(_MIGRATE_STATE)


def _collect_migrate_files(src_root):
    """清点待迁移文件。使用 os.scandir，避免大目录下额外开销。"""
    files = []
    total = 0
    stack = [src_root]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            sz = e.stat(follow_symlinks=False).st_size
                            rel = os.path.relpath(e.path, src_root)
                            files.append((e.path, rel, sz))
                            total += sz
                    except OSError:
                        pass
        except OSError:
            pass
    files.sort(key=lambda x: x[1].lower())
    return files, total


def _collect_migrate_index(root):
    """一次遍历目录，返回 {相对路径小写: (原始相对路径, 大小)}。
    exFAT 外接盘上逐个 os.path.getsize() 会很慢，整树 scandir 快很多。"""
    index = {}
    if not root or not os.path.isdir(root):
        return index
    stack = [root]
    while stack:
        d = stack.pop()
        try:
            with os.scandir(d) as it:
                for e in it:
                    try:
                        if e.is_dir(follow_symlinks=False):
                            stack.append(e.path)
                        elif e.is_file(follow_symlinks=False):
                            rel = os.path.relpath(e.path, root)
                            index[rel.lower()] = (rel, e.stat(follow_symlinks=False).st_size)
                    except OSError:
                        pass
        except OSError:
            pass
    return index


def _file_fingerprint(path, max_bytes=512 * 1024 * 1024):
    """给关键文件算 SHA-256；超大文件退化为头尾抽样 + 文件大小，避免迁移校验太久。"""
    size = os.path.getsize(path)
    h = hashlib.sha256()
    with open(path, "rb") as f:
        if size <= max_bytes:
            while True:
                buf = f.read(4 * 1024 * 1024)
                if not buf:
                    break
                h.update(buf)
        else:
            sample = 8 * 1024 * 1024
            h.update(f.read(sample))
            f.seek(-sample, os.SEEK_END)
            h.update(f.read(sample))
            h.update(str(size).encode("ascii"))
    return h.hexdigest()


def _commit_game_record(gid, new_exe, total_bytes):
    data = load_data()
    game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
    if not game:
        raise RuntimeError("游戏记录不存在")
    game["exe"] = new_exe
    game["size_gb"] = round(total_bytes / (1024 ** 3), 2) if total_bytes else game.get("size_gb", 0)
    game["migrated_at"] = int(time.time())
    save_data(data)


def _remove_old_tree(src_root):
    if not src_root or not os.path.isdir(src_root):
        return ""
    try:
        shutil.rmtree(src_root)
        return ""
    except Exception as e:
        log("migrate cleanup error: " + traceback.format_exc())
        return str(e)


def run_migrate_job(jid, resume=False):
    """在后台迁移游戏。复制走暂存目录，支持暂停、继续、异常退出恢复。"""
    t0 = time.time()
    st = _migration_snapshot()
    gid = st.get("game_id")
    src_root = st.get("src_root") or ""
    dest_root = st.get("dest_root") or ""
    staging_root = st.get("staging_root") or (dest_root + ".hub-migrating")
    old_exe = st.get("old_exe") or ""
    rel_exe = st.get("rel_exe") or os.path.relpath(old_exe, src_root)
    new_exe = st.get("new_exe") or os.path.normpath(os.path.join(dest_root, rel_exe))
    total = int(st.get("total") or 0)
    mode = st.get("mode") or "copy"
    cancel_ev = _MIGRATE_RUNTIME.get("cancel")
    _MIGRATE_RATE.update({"t": time.time(), "moved": int(st.get("moved") or 0), "speed": 0.0})

    try:
        job_update(jid, status="running", phase="正在准备迁移…")
        _migration_update(force=True, status="running", stage="preparing", error="", phase="正在准备迁移…")

        # ---------- 同盘移动：直接改目录名，立刻完成 ----------
        if mode == "move":
            if os.path.isdir(dest_root) and not os.path.isdir(src_root):
                if not os.path.isfile(new_exe):
                    raise RuntimeError("目标目录不完整，找不到启动文件")
                if not total:
                    total = dir_size_bytes(dest_root)
                _migration_update(force=True, phase="正在更新游戏位置…", progress=99)
                _commit_game_record(gid, new_exe, total)
                _migration_finish_done(jid, {
                    "old_root": src_root, "new_root": dest_root, "new_exe": new_exe,
                    "leftovers": False, "total_bytes": total, "mode": "move",
                    "verified": True, "verify_summary": "同盘移动，文件未复制，启动文件已确认",
                    "verify_files": 0, "verify_hashes": 0,
                }, time.time() - t0)
                return
            if not os.path.isdir(src_root):
                raise RuntimeError("找不到原游戏文件夹")
            if os.path.isdir(dest_root):
                raise RuntimeError("目标位置已有同名文件夹")
            os.makedirs(os.path.dirname(dest_root), exist_ok=True)
            _migration_update(force=True, phase="正在瞬间移动文件夹…", stage="moving", progress=30)
            try:
                os.rename(src_root, dest_root)
            except OSError as e:
                if os.path.isdir(dest_root):
                    raise
                # 同盘判断失效（例如目录挂载点）时自动回退为复制模式
                log("same-drive rename failed, fallback to copy: " + str(e))
                mode = "copy"
                staging_root = dest_root + ".hub-migrating"
                _migration_update(force=True, mode="copy", staging_root=staging_root,
                                  phase="改为复制模式…", stage="preparing")
            else:
                if not os.path.isfile(new_exe):
                    raise RuntimeError("移动完成但找不到启动文件，未更新游戏位置")
                if not total:
                    total = dir_size_bytes(dest_root)
                _migration_update(force=True, phase="正在更新游戏位置…", stage="committing", progress=99)
                _commit_game_record(gid, new_exe, total)
                _migration_finish_done(jid, {
                    "old_root": src_root, "new_root": dest_root, "new_exe": new_exe,
                    "leftovers": False, "total_bytes": total, "mode": "move",
                    "verified": True, "verify_summary": "同盘移动，文件未复制，启动文件已确认",
                    "verify_files": 0, "verify_hashes": 0,
                }, time.time() - t0)
                return

        # ---------- 已经完成目录改名、只差收尾的恢复场景 ----------
        if os.path.isdir(dest_root) and not os.path.isdir(staging_root):
            if not os.path.isfile(new_exe):
                raise RuntimeError("目标目录不完整，找不到启动文件")
            if not total:
                total = dir_size_bytes(dest_root)
            _migration_update(force=True, phase="正在更新游戏位置…", stage="committing", progress=99)
            _commit_game_record(gid, new_exe, total)
            _migration_update(force=True, phase="正在清理旧文件夹…", stage="cleanup", progress=99)
            leftovers = _remove_old_tree(src_root)
            _migration_finish_done(jid, {
                "old_root": src_root, "new_root": dest_root, "new_exe": new_exe,
                "leftovers": bool(leftovers), "total_bytes": total, "mode": "copy",
                "verified": True, "verify_summary": "上次已完成复制，启动文件已确认",
                "verify_files": 0, "verify_hashes": 0,
            }, time.time() - t0)
            return

        if not os.path.isdir(src_root):
            raise RuntimeError("找不到原游戏文件夹，无法继续迁移")
        if os.path.isdir(dest_root):
            raise RuntimeError("目标位置已有同名文件夹")

        os.makedirs(staging_root, exist_ok=True)
        _migration_update(force=True, phase="正在清点文件…", stage="preparing")
        files, total_scan = _collect_migrate_files(src_root)
        if total_scan > 0:
            total = total_scan
        if not files:
            raise RuntimeError("游戏文件夹是空的，无法迁移")
        _migration_update(force=True, total=total, total_files=len(files), stage="copying",
                          phase="正在检查已复制的文件…")

        # 断点续搬：一次遍历暂存目录建立索引，已经完整的文件直接跳过
        staging_index = _collect_migrate_index(staging_root)
        if cancel_ev and cancel_ev.is_set():
            raise MigrationCancelled()
        src_rel_keys = {rel.lower() for _, rel, _ in files}
        # 清掉上次中断遗留的半截临时文件（只清理确实对应源文件的 *.hubpart）
        for key, (rel, _sz) in list(staging_index.items()):
            if key.endswith(".hubpart") and key[:-8] in src_rel_keys:
                try:
                    os.remove(os.path.join(staging_root, rel))
                    del staging_index[key]
                except OSError:
                    pass
        moved = 0
        for fp, rel, sz in files:
            item = staging_index.get(rel.lower())
            if item and item[1] == sz:
                moved += sz
        _migration_progress(jid, moved, total, phase="正在准备复制文件…", force=True)
        # 续搬跳过的部分不算复制速度，从当前进度重新统计
        with _MIGRATE_LOCK:
            _MIGRATE_RATE.update({"t": time.time(), "moved": moved, "speed": 0.0})

        made_dirs = set()
        last_prog = 0.0
        for fp, rel, sz in files:
            if cancel_ev and cancel_ev.is_set():
                raise MigrationCancelled()
            dst = os.path.join(staging_root, rel)
            item = staging_index.get(rel.lower())
            if item and item[1] == sz:
                continue
            parent = os.path.dirname(dst)
            if parent not in made_dirs:
                os.makedirs(parent, exist_ok=True)
                made_dirs.add(parent)
            part = dst + ".hubpart"
            base_moved = moved
            phase_txt = "正在复制 " + os.path.basename(fp)[:60]
            _migration_progress(jid, moved, total, phase=phase_txt)
            with open(fp, "rb") as fin, open(part, "wb") as fout:
                while True:
                    if cancel_ev and cancel_ev.is_set():
                        raise MigrationCancelled()
                    try:
                        buf = fin.read(8 * 1024 * 1024)
                    except OSError as e:
                        raise RuntimeError("读取失败：" + rel + "（" + str(e) + "）")
                    if not buf:
                        break
                    try:
                        fout.write(buf)
                    except OSError as e:
                        raise RuntimeError("写入失败：" + rel + "（" + str(e) + "）")
                    moved = base_moved + (fout.tell() if hasattr(fout, "tell") else len(buf))
                    now = time.time()
                    if now - last_prog >= 0.25:
                        last_prog = now
                        _migration_progress(jid, min(moved, total) if total else moved, total, phase=phase_txt)
            try:
                shutil.copystat(fp, part)
            except Exception:
                pass
            os.replace(part, dst)
            staging_index[rel.lower()] = (rel, sz)
            moved = base_moved + sz
            _migration_progress(jid, min(moved, total) if total else moved, total, phase=phase_txt)

        if cancel_ev and cancel_ev.is_set():
            raise MigrationCancelled()

        # ---------- 校验：逐个文件大小 + 总数 + 启动文件/关键文件指纹 ----------
        _migration_update(force=True, phase="正在核对文件数量和大小…", stage="verifying", progress=99)
        staging_check = _collect_migrate_index(staging_root)
        checked_total = 0
        checked_count = 0
        for fp, rel, sz in files:
            if cancel_ev and cancel_ev.is_set():
                raise MigrationCancelled()
            item = staging_check.get(rel.lower())
            if not item or item[1] != sz:
                raise RuntimeError("复制校验失败：" + rel + " 大小不一致，原游戏文件没有改动")
            checked_total += sz
            checked_count += 1
        if checked_count != len(files) or len(staging_check) != len(files):
            raise RuntimeError("复制校验失败：文件数量不一致，原游戏文件没有改动")
        if rel_exe.lower() not in staging_check:
            raise RuntimeError("复制校验失败：找不到启动文件，原游戏文件没有改动")
        if total and checked_total != total:
            raise RuntimeError("复制校验失败：总大小不一致，原游戏文件没有改动")

        hash_targets = []
        exe_rel = None
        for fp, rel, sz in files:
            if rel.lower() == rel_exe.lower():
                exe_rel = rel
                break
        if exe_rel:
            hash_targets.append(exe_rel)
        others = sorted(
            [(fp, rel, sz) for fp, rel, sz in files if rel.lower() != rel_exe.lower() and sz <= 256 * 1024 * 1024],
            key=lambda x: -x[2],
        )
        hash_budget = 768 * 1024 * 1024
        for fp, rel, sz in others:
            if len(hash_targets) >= 3 or sz > hash_budget:
                continue
            hash_targets.append(rel)
            hash_budget -= sz
        hash_ok = 0
        for rel in hash_targets:
            if cancel_ev and cancel_ev.is_set():
                raise MigrationCancelled()
            _migration_update(force=True, phase="正在校验关键文件指纹…", stage="verifying", progress=99)
            src_fp = os.path.join(src_root, rel)
            dst_fp = os.path.join(staging_root, rel)
            try:
                if _file_fingerprint(src_fp) != _file_fingerprint(dst_fp):
                    raise RuntimeError("复制校验失败：" + rel + " 内容不一致，原游戏文件没有改动")
            except OSError as ex:
                raise RuntimeError("复制校验失败：读取 " + rel + " 出错（" + str(ex) + "），原游戏文件没有改动")
            hash_ok += 1
        verify_summary = f"{checked_count} 个文件大小一致，{hash_ok} 个关键文件指纹一致"
        _migration_update(force=True, phase="校验通过，正在更新游戏位置…", stage="committing",
                          progress=99, verify_summary=verify_summary, verified=True)

        # ---------- 原子改名 + 更新记录 ----------
        _migration_update(force=True, phase="正在更新游戏位置…", stage="committing", progress=99)
        os.makedirs(os.path.dirname(dest_root), exist_ok=True)
        os.rename(staging_root, dest_root)
        try:
            _commit_game_record(gid, new_exe, total)
        except Exception:
            # 更新记录失败时退回暂存目录，避免半成品占用正式目录
            try:
                os.rename(dest_root, staging_root)
            except Exception:
                log("rollback rename error: " + traceback.format_exc())
            raise

        # ---------- 清理旧文件 ----------
        _migration_update(force=True, phase="正在清理旧文件夹…", stage="cleanup", progress=99)
        leftovers = _remove_old_tree(src_root)
        _migration_finish_done(jid, {
            "old_root": src_root, "new_root": dest_root, "new_exe": new_exe,
            "leftovers": bool(leftovers), "total_bytes": total, "mode": "copy",
            "verified": True, "verify_summary": verify_summary,
            "verify_files": checked_count, "verify_hashes": hash_ok,
        }, time.time() - t0)
    except MigrationCancelled:
        with _MIGRATE_LOCK:
            _MIGRATE_STATE.update({
                "status": "interrupted",
                "stage": "interrupted",
                "phase": "迁移已暂停，原文件还在，可以继续",
                "speed_bps": 0,
                "eta_sec": None,
                "error": "",
                "updated_at": time.time(),
            })
            st2 = copy.deepcopy(_MIGRATE_STATE)
        try:
            _write_migrate_file(st2)
        except Exception:
            log("persist migrate state error: " + traceback.format_exc())
        job_update(jid, status="cancelled", phase="迁移已暂停", error="")
    except Exception as e:
        log("migrate job error: " + traceback.format_exc())
        msg = str(e) or traceback.format_exc().splitlines()[-1]
        _migration_mark_failed(jid, "迁移中断：" + msg)
    finally:
        _migration_cleanup_runtime()


# ----------------------------------------------------------------------------
# 状态组装
# ----------------------------------------------------------------------------
def build_state():
    data = load_data()
    procs = process_names()
    now = time.time()
    games_out = []
    for g in data.get("games", []):
        g = dict(g)
        exe = g.get("exe", "")
        drive = os.path.splitdrive(exe)[0].upper() if exe else ""
        exists = bool(exe) and os.path.exists(exe)
        running = exists and game_running(g, procs)
        g["drive"] = drive
        g["exists"] = exists
        g["running"] = running
        g["play_seconds"] = int(g.get("play_seconds") or 0)
        g["cover_custom"] = g.get("cover_custom") or ""
        # 游戏进度与元数据
        status = str(g.get("status") or "")
        g["status"] = status if status in ("playing", "completed", "onhold", "dropped") else ""
        try:
            g["rating"] = max(0, min(10, int(float(g.get("rating") or 0))))
        except Exception:
            g["rating"] = 0
        g["tags"] = normalize_tags(g.get("tags"))
        g["series"] = str(g.get("series") or "").strip()[:60]
        try:
            root_dir = compute_game_root(os.path.dirname(exe)) if exe and os.path.isdir(os.path.dirname(exe)) else ""
        except Exception:
            root_dir = ""
        g["root_dir"] = root_dir
        g["root_name"] = os.path.basename(root_dir) if root_dir else ""
        if running:
            start = PLAY_TRACK.get(g.get("id"))
            g["session_seconds"] = max(0, int(now - start)) if start else 0
        else:
            g["session_seconds"] = 0
        # 启动方案
        profiles = []
        for idx, p in enumerate(g.get("profiles") or []):
            if not isinstance(p, dict):
                continue
            np = _normalize_profile(p)
            if not np.get("id"):
                np["id"] = f"p_legacy_{idx}"
            profiles.append(np)
        g["profiles"] = profiles
        active = str(g.get("active_profile_id") or "")
        if active and not any(p["id"] == active for p in profiles):
            active = ""
        g["active_profile_id"] = active
        g["active_profile_name"] = next((p["name"] for p in profiles if p["id"] == active), "")
        # 存档保护
        g["save_paths"] = [str(x).strip() for x in (g.get("save_paths") or []) if str(x).strip()]
        g["save_auto"] = bool(g.get("save_auto", True))
        g["save_resolved"] = resolve_save_paths(g)
        backups = list_save_backups(g.get("id") or "", limit=30)
        g["save_backups"] = backups
        g["save_last_backup"] = backups[0] if backups else None
        # ffeus 资源库来源与“游戏启动说明”
        src = g.get("source") if isinstance(g.get("source"), dict) else None
        if src:
            if src.get("provider") == "123zyk":
                src["downloads"] = [
                    d for d in (src.get("downloads") or [])
                    if isinstance(d, dict) and _is_pan_url(d.get("url"))
                ][:8]
            g["source"] = src
        else:
            g["source"] = None
        try:
            note = find_launch_note_info(root_dir, preferred_exe=exe) if (exists and root_dir) else {"found": False}
        except Exception:
            note = {"found": False}
        if note.get("found"):
            g["launch_note"] = {
                "file_name": note.get("file_name") or "",
                "text": (note.get("text") or "")[:600],
                "exe": note.get("exe") or "",
                "exe_name": note.get("exe_name") or "",
                "matches_exe": bool(note.get("exe") and os.path.normcase(note.get("exe")) == os.path.normcase(exe)),
            }
        else:
            g["launch_note"] = None
        g["path_warning"] = path_warning_for(root_dir) if exists else ""
        games_out.append(g)

    last_mig = _last_migration_map(games_out)
    for g in games_out:
        g["last_migration"] = last_mig.get(g.get("id"))

    trainers_out = []
    game_ids = {g["id"] for g in games_out}
    ce_path = find_cheat_engine(data)
    for idx, t in enumerate(data.get("trainers", [])):
        item = normalize_trainer(t, idx)
        if item.get("game_id") not in game_ids:
            item["game_id"] = None
        item["exists"] = os.path.exists(item.get("path", ""))
        item["running"] = os.path.basename(item.get("path", "")).lower() in procs
        item["ce_available"] = bool(ce_path) if item.get("kind") == "ct" else False
        trainers_out.append(item)
    trainers_out.sort(key=lambda x: (int(x.get("sort_order") or 0), x.get("name") or ""))
    for idx, item in enumerate(trainers_out):
        item["sort_order"] = idx

    total_gb = round(sum(float(g.get("size_gb") or 0) for g in games_out), 1)
    drives = sorted({g["drive"] for g in games_out if g.get("drive")})
    linked = sum(1 for t in trainers_out if t.get("game_id"))
    with_trainers = sum(
        1 for g in games_out if any(t.get("game_id") == g["id"] and t.get("enabled", True) for t in trainers_out)
    )
    total_play = sum(int(g.get("play_seconds") or 0) for g in games_out)
    missing_covers = sum(1 for g in games_out if not g.get("cover"))
    stats = {
        "count": len(games_out),
        "total_gb": total_gb,
        "trainers": len(trainers_out),
        "trainers_linked": linked,
        "with_trainers": with_trainers,
        "running": sum(1 for g in games_out if g["running"]),
        "drives": drives,
        "total_play_seconds": total_play,
        "missing_covers": missing_covers,
        "fixed_drives": [d.rstrip("\\") for d in fixed_drives()],
        "drive_info": drive_info(),
        "save_protected": sum(1 for g in games_out if g.get("save_paths")),
        "save_backups": sum(len(g.get("save_backups") or []) for g in games_out),
    }
    settings = data.get("settings") if isinstance(data.get("settings"), dict) else {}
    settings_out = {
        "cheat_engine_path": str(settings.get("cheat_engine_path") or ""),
        "cheat_engine_found": ce_path,
        "saved_filters": settings.get("saved_filters") if isinstance(settings.get("saved_filters"), list) else [],
        "metadata_sources": metadata_public(data),
        "sync": sync_public(data),
        "integration": {
            "autostart": autostart_public(),
            "tray": tray_public(data),
            "desktop_dir": get_desktop_dir(),
            "steam_users": find_steam_shortcut_files(),
        },
    }
    return {"games": games_out, "trainers": trainers_out, "stats": stats, "migration": _migration_public(), "settings": settings_out}


# ----------------------------------------------------------------------------
# 文件选择
# ----------------------------------------------------------------------------
def pick_file(title, spec):
    picker = BASE / "picker.py"
    try:
        proc = subprocess.run(
            [sys.executable, str(picker), title, spec],
            capture_output=True,
            timeout=900,
        )
        raw = proc.stdout.decode("utf-8", errors="ignore").strip()
        return raw or None
    except subprocess.TimeoutExpired:
        return None
    except Exception:
        log("pick_file error: " + traceback.format_exc())
        return None


def pick_folder(title, initial=""):
    picker = BASE / "picker_folder.py"
    try:
        proc = subprocess.run(
            [sys.executable, str(picker), title, initial or ""],
            capture_output=True,
            timeout=900,
        )
        raw = proc.stdout.decode("utf-8", errors="ignore").strip()
        return raw or None
    except subprocess.TimeoutExpired:
        return None
    except Exception:
        log("pick_folder error: " + traceback.format_exc())
        return None


def _prepare_migration_save_backup(game, reason="pre_migrate"):
    """迁移/撤销前先备份存档。没有存档位置或路径暂不存在时放行并返回提示；复制失败则阻止迁移。"""
    gid = game.get("id")
    if not (game.get("save_paths") or []):
        return {"ok": True, "id": "", "note": "还没有设置存档位置，这次不会自动备份存档"}
    res = create_save_backup(gid, reason, game)
    if res.get("ok"):
        b = res.get("backup") or {}
        return {"ok": True, "id": b.get("id") or "", "note": "", "backup": b}
    if res.get("code") in ("no_paths", "missing"):
        return {"ok": True, "id": "", "note": "存档位置现在没有文件，已跳过备份"}
    return {"ok": False, "error": res.get("error") or "复制存档失败"}


def _spawn_migration(game, src_root, dest_root, save_backup_id="", rollback_of=""):
    """所有校验通过后，创建后台迁移任务。普通迁移与撤销迁移共用同一套复制/校验逻辑。"""
    gid = game.get("id")
    exe = game.get("exe") or ""
    rel_exe = os.path.relpath(exe, src_root)
    new_exe = os.path.normpath(os.path.join(dest_root, rel_exe))
    same_drive = os.path.normcase(os.path.splitdrive(src_root)[0]) == os.path.normcase(os.path.splitdrive(dest_root)[0])
    mode = "move" if same_drive else "copy"
    staging_root = "" if mode == "move" else (dest_root + ".hub-migrating")
    total = int(float(game.get("size_gb") or 0) * (1024 ** 3))
    if total <= 0:
        total = dir_size_bytes(src_root)
    jid = job_create("migrate")
    now = time.time()
    is_rb = bool(rollback_of)
    start_phase = "正在准备撤销迁移…" if is_rb else "正在准备迁移…"
    st = {
        "job_id": jid,
        "status": "running",
        "stage": "preparing",
        "game_id": gid,
        "game_name": game.get("name") or "",
        "src_root": src_root,
        "dest_root": dest_root,
        "staging_root": staging_root,
        "old_exe": exe,
        "new_exe": new_exe,
        "rel_exe": rel_exe,
        "total": total,
        "total_files": 0,
        "moved": 0,
        "progress": 0,
        "phase": start_phase,
        "speed_bps": 0,
        "eta_sec": None,
        "mode": mode,
        "started_at": now,
        "updated_at": now,
        "error": "",
        "result": None,
        "save_backup_id": save_backup_id,
        "rollback_of": rollback_of,
        "is_rollback": is_rb,
        "verified": False,
        "verify_summary": "",
    }
    with _MIGRATE_LOCK:
        _MIGRATE_STATE.clear()
        _MIGRATE_STATE.update(st)
        _MIGRATE_RATE.update({"t": now, "moved": 0, "speed": 0.0})
        _MIGRATE_LAST_PERSIST[0] = 0.0
        try:
            _write_migrate_file(st)
        except Exception:
            log("persist migrate state error: " + traceback.format_exc())
        ev = threading.Event()
        th = threading.Thread(target=run_migrate_job, args=(jid,), daemon=True, name="gamehub-migrate")
        _MIGRATE_RUNTIME.update({"thread": th, "cancel": ev, "job_id": jid})
    job_update(jid, status="running", phase=start_phase, progress=0, moved=0, total=total,
               src_root=src_root, dest_root=dest_root, game_id=gid, game_name=game.get("name") or "",
               mode=mode, speed_bps=0, eta_sec=None, is_rollback=is_rb)
    th.start()
    return {
        "job_id": jid, "dest_root": dest_root, "total_bytes": total, "mode": mode,
        "save_backup_id": save_backup_id, "is_rollback": is_rb,
    }


def _launch_trainers_later(game, trainers, delay, admin=False):
    def run():
        try:
            if delay and delay > 0:
                time.sleep(min(60, int(delay)))
            for t in trainers:
                p = t.get("path") or ""
                if not p or not os.path.exists(p):
                    log(f"delayed trainer missing: {p}")
                    continue
                ok, err = launch_trainer_record(t, admin=admin)
                log(f"delayed trainer launch {'ok' if ok else 'failed'}: {t.get('name')} ({p}) {err}")
        except Exception:
            log("delayed trainer launch error: " + traceback.format_exc())
    threading.Thread(target=run, daemon=True, name="gamehub-trainer-launch").start()


# ----------------------------------------------------------------------------
# HTTP 服务
# ----------------------------------------------------------------------------
class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "GameHub/2.0"

    def log_message(self, fmt, *args):
        pass

    # ---------- 基础响应 ----------
    def _send(self, status, body, ctype="application/json; charset=utf-8", cache="no-store"):
        if isinstance(body, str):
            body = body.encode("utf-8")
        self.send_response(status)
        self.send_header("Content-Type", ctype)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", cache)
        self.send_header("X-Content-Type-Options", "nosniff")
        self.end_headers()
        try:
            self.wfile.write(body)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _json(self, obj, status=200):
        self._send(status, json.dumps(obj, ensure_ascii=False))

    def _ok(self, **extra):
        payload = {"ok": True}
        payload.update(extra)
        self._json(payload)

    def _err(self, message, status=400):
        self._json({"ok": False, "error": message}, status)

    def _read_body(self):
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        if length > 16_000_000:
            return None
        if length <= 0:
            return {}
        raw = self.rfile.read(length)
        try:
            return json.loads(raw.decode("utf-8"))
        except Exception:
            return None

    def _serve_image(self, folder, name):
        name = os.path.basename(urllib.parse.unquote(name))
        f = folder / name
        types = {
            ".png": "image/png", ".ico": "image/x-icon", ".jpg": "image/jpeg",
            ".jpeg": "image/jpeg", ".webp": "image/webp", ".svg": "image/svg+xml",
        }
        ctype = types.get(f.suffix.lower())
        if f.is_file() and ctype:
            self._send(200, f.read_bytes(), ctype, cache="public, max-age=86400")
            return True
        return False

    # ---------- GET ----------
    def do_GET(self):
        try:
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            if path in ("/", "/index.html"):
                html = INDEX_FILE.read_text(encoding="utf-8").replace("__API_TOKEN__", TOKEN)
                self._send(200, html, "text/html; charset=utf-8")
                return
            if path.startswith("/icons/"):
                if not self._serve_image(ICON_DIR, path[len("/icons/"):]):
                    self._err("not found", 404)
                return
            if path.startswith("/covers/"):
                if not self._serve_image(COVER_DIR, path[len("/covers/"):]):
                    self._err("not found", 404)
                return
            if path == "/api/state":
                self._json(build_state())
                return
            if path == "/api/migrate_status":
                self._json({"ok": True, "migration": _migration_public()})
                return
            if path == "/api/ping":
                self._json({"ok": True, "app": "gamehub"})
                return
            if path == "/api/jobs":
                qs = urllib.parse.parse_qs(parsed.query)
                jid = (qs.get("id") or [""])[0]
                job = job_get(jid)
                if not job:
                    self._err("任务不存在", 404)
                else:
                    self._json(job)
                return
            self._err("not found", 404)
        except Exception:
            log("GET error: " + traceback.format_exc())
            self._err("server error", 500)

    # ---------- POST ----------
    def do_POST(self):
        try:
            if self.headers.get("X-Hub-Token") != TOKEN:
                self._err("forbidden", 403)
                return
            parsed = urllib.parse.urlparse(self.path)
            path = parsed.path
            # 原始二进制上传（拖入 ZIP / 文件夹导入修改器）
            if path == "/api/trainer_import_zip_raw":
                self._api_trainer_import_zip_raw(parsed)
                return
            if path == "/api/trainer_import_file_raw":
                self._api_trainer_import_file_raw(parsed)
                return
            body = self._read_body()
            if body is None:
                self._err("bad request", 400)
                return
            routes = {
                "/api/launch": self._api_launch,
                "/api/trainer_launch": self._api_trainer_launch,
                "/api/stop": self._api_stop,
                "/api/open_folder": self._api_open_folder,
                "/api/update_game": self._api_update_game,
                "/api/add_game": self._api_add_game,
                "/api/remove_game": self._api_remove_game,
                "/api/clean_missing": self._api_clean_missing,
                "/api/add_trainer": self._api_add_trainer,
                "/api/update_trainer": self._api_update_trainer,
                "/api/remove_trainer": self._api_remove_trainer,
                "/api/pick_exe": self._api_pick_exe,
                "/api/scan_start": self._api_scan_start,
                "/api/scan_add": self._api_scan_add,
                "/api/steam_sync": self._api_steam_sync,
                "/api/steam_sync_all": self._api_steam_sync_all,
                "/api/steam_search": self._api_steam_search,
                "/api/steam_apply": self._api_steam_apply,
                "/api/steam_clear": self._api_steam_clear,
                "/api/metadata_search": self._api_metadata_search,
                "/api/source_search": self._api_source_search,
                "/api/source_apply": self._api_source_apply,
                "/api/source_check": self._api_source_check,
                "/api/source_ack": self._api_source_ack,
                "/api/apply_launch_note": self._api_apply_launch_note,
                "/api/cover_apply_external": self._api_cover_apply_external,
                "/api/metadata_settings_save": self._api_metadata_settings_save,
                "/api/cover_set": self._api_cover_set,
                "/api/cover_reset": self._api_cover_reset,
                "/api/health_scan": self._api_health_scan,
                "/api/health_fix": self._api_health_fix,
                "/api/relocate_game": self._api_relocate_game,
                "/api/integration_info": self._api_integration_info,
                "/api/shortcut_desktop": self._api_shortcut_desktop,
                "/api/shortcuts_steam_apply": self._api_shortcuts_steam_apply,
                "/api/autostart_set": self._api_autostart_set,
                "/api/tray_set": self._api_tray_set,
                "/api/sync_settings_save": self._api_sync_settings_save,
                "/api/sync_status": self._api_sync_status,
                "/api/sync_upload": self._api_sync_upload,
                "/api/sync_download": self._api_sync_download,
                "/api/share_code_export": self._api_share_code_export,
                "/api/share_code_preview": self._api_share_code_preview,
                "/api/share_code_import": self._api_share_code_import,
                "/api/profile_save": self._api_profile_save,
                "/api/profile_delete": self._api_profile_delete,
                "/api/profile_activate": self._api_profile_activate,
                "/api/profiles_export": self._api_profiles_export,
                "/api/profiles_import": self._api_profiles_import,
                "/api/pick_folder": self._api_pick_folder,
                "/api/save_scan": self._api_save_scan,
                "/api/save_config": self._api_save_config,
                "/api/save_backup": self._api_save_backup,
                "/api/save_restore": self._api_save_restore,
                "/api/save_restore_preview": self._api_save_restore_preview,
                "/api/save_export": self._api_save_export,
                "/api/save_import": self._api_save_import,
                "/api/save_backup_delete": self._api_save_backup_delete,
                "/api/trainer_reorder": self._api_trainer_reorder,
                "/api/trainer_import_folder": self._api_trainer_import_folder,
                "/api/trainer_import_finalize": self._api_trainer_import_finalize,
                "/api/cheat_engine_pick": self._api_cheat_engine_pick,
                "/api/save_filter": self._api_save_filter,
                "/api/save_filter_delete": self._api_save_filter_delete,
                "/api/cache_stats": self._api_cache_stats,
                "/api/cache_clean": self._api_cache_clean,
                "/api/migrate_start": self._api_migrate_start,
                "/api/migrate_rollback": self._api_migrate_rollback,
                "/api/migrate_cancel": self._api_migrate_cancel,
                "/api/migrate_resume": self._api_migrate_resume,
                "/api/migrate_discard": self._api_migrate_discard,
                "/api/migrate_dismiss": self._api_migrate_dismiss,
            }
            fn = routes.get(path)
            if not fn:
                self._err("not found", 404)
                return
            fn(body)
        except Exception:
            log("POST error: " + traceback.format_exc())
            self._err("server error: " + traceback.format_exc().splitlines()[-1], 500)

    # ---------- API ----------
    def _api_launch(self, body):
        gid = body.get("game_id")
        profile_id = str(body.get("profile_id") or "").strip()
        trainer_id = body.get("trainer_id")
        with _MIGRATE_LOCK:
            migrating = (_MIGRATE_STATE.get("status") == "running" and _MIGRATE_STATE.get("game_id") == gid)
        if migrating:
            return self._err("这款游戏正在迁移，暂时不能启动；其他游戏可以照常玩")
        data = load_data()
        game = next((g for g in data.get("games", []) if g["id"] == gid), None)
        if not game:
            return self._err("游戏不存在")
        if not os.path.exists(game.get("exe", "")):
            return self._err("可执行文件不存在，可能被移动或删除了")

        profile = None
        profile_name = ""
        mode = "plain"
        if profile_id and profile_id != "default":
            for raw_p in (game.get("profiles") or []):
                if isinstance(raw_p, dict) and str(raw_p.get("id") or "") == profile_id:
                    profile = _normalize_profile(raw_p)
                    break
            if not profile:
                return self._err("这个启动方案不存在了，请刷新后再试")

        args = game.get("args", "")
        admin = False
        delay = 5
        trainers = []
        missing_trainers = 0
        if profile is not None:
            mode = "profile"
            profile_name = profile["name"]
            args = profile["args"]
            admin = bool(profile["run_as_admin"])
            delay = int(profile["trainer_delay"])
            tmap = {t["id"]: t for t in data.get("trainers", [])}
            for tid in profile["trainer_ids"]:
                t = tmap.get(tid)
                if t and t.get("game_id") == gid and t.get("enabled", True) and os.path.exists(t.get("path", "")):
                    trainers.append(t)
                elif t and not t.get("enabled", True):
                    continue
                else:
                    missing_trainers += 1
        elif trainer_id:
            tr = next((t for t in data.get("trainers", []) if t.get("id") == trainer_id), None)
            if not tr:
                return self._err("修改器不存在")
            if not tr.get("enabled", True):
                return self._err("这个修改器已停用，先在修改器页启用它")
            if not os.path.exists(tr.get("path", "")):
                return self._err("修改器文件不存在，可能被移动或删除了")
            if str(tr.get("path") or "").lower().endswith(".ct") and not find_cheat_engine(data):
                return self._err("这个修改器是 .ct 脚本，还没有配置 Cheat Engine；请先在修改器页点“设置 CE”")
            mode = "trainer"
            trainers = [tr]
        if profile is not None and profile["trainer_ids"] and not trainers:
            return self._err("这个方案里的修改器文件都找不到了，请检查修改器位置或编辑方案")
        if trainers and any(str(t.get("path") or "").lower().endswith(".ct") for t in trainers) and not find_cheat_engine(data):
            return self._err("方案里包含 .ct 脚本，还没有配置 Cheat Engine；请先在修改器页点“设置 CE”")

        ok = shell_open(game["exe"], args, admin=admin)
        if not ok:
            hint = "（如果弹出权限提示，需要点“是”）" if admin else "（可能被权限拦截）"
            return self._err("系统未能启动该程序" + hint)
        if trainers:
            _launch_trainers_later(copy.deepcopy(game), [dict(t) for t in trainers], delay, admin)
        game["last_played"] = datetime.now().strftime("%Y-%m-%d %H:%M")
        game["play_count"] = int(game.get("play_count") or 0) + 1
        save_data(data)
        if trainers:
            wait_txt = f"{delay} 秒后" if delay > 0 else "稍后"
            msg = f"已启动 {game['name']}，{wait_txt}自动打开 {len(trainers)} 个修改器"
            if missing_trainers:
                msg += f"（有 {missing_trainers} 个修改器找不到了，已跳过）"
        else:
            msg = f"已启动 {game['name']}"
        self._ok(
            message=msg, launch_mode=mode, profile_name=profile_name,
            trainers=[t.get("name") or "" for t in trainers], trainer_delay=delay,
        )

    # ---------- 启动方案 / 存档保护 / 文件夹选择 ----------
    def _api_profile_save(self, body):
        gid = body.get("game_id")
        data = load_data()
        game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
        if not game:
            return self._err("游戏不存在")
        raw = body.get("profile") if isinstance(body.get("profile"), dict) else body
        name = str(raw.get("name") or "").strip()
        if not name:
            return self._err("给方案起个名字吧")
        if len(name) > 24:
            return self._err("方案名字最多 24 个字")
        profiles = []
        for idx, p in enumerate(game.get("profiles") or []):
            if isinstance(p, dict):
                np = _normalize_profile(p)
                if not np.get("id"):
                    np["id"] = f"p_legacy_{idx}"
                profiles.append(np)
        pid = str(raw.get("id") or "").strip()
        existing = next((p for p in profiles if p["id"] == pid), None) if pid else None
        if pid and not existing:
            return self._err("要修改的启动方案不存在")
        if not existing and len(profiles) >= 12:
            return self._err("每款游戏最多保存 12 个启动方案")
        if any(p["name"].lower() == name.lower() and (not existing or p["id"] != existing["id"]) for p in profiles):
            return self._err("已经有同名的启动方案了，换个名字吧")
        valid_trainer_ids = {t["id"] for t in data.get("trainers", []) if t.get("game_id") == gid}
        tid_in = raw.get("trainer_ids") if isinstance(raw.get("trainer_ids"), list) else []
        ids = []
        for tid in tid_in:
            s = str(tid or "")
            if s in valid_trainer_ids and s not in ids:
                ids.append(s)
        try:
            delay = int(float(raw.get("trainer_delay", 5)))
        except Exception:
            delay = 5
        delay = max(0, min(60, delay))
        args = str(raw.get("args") or "").strip()[:500]
        admin = bool(raw.get("run_as_admin"))
        if existing:
            existing.update({"name": name, "args": args, "run_as_admin": admin,
                             "trainer_delay": delay, "trainer_ids": ids})
            saved = existing
        else:
            saved = {
                "id": _new_profile_id(), "name": name, "args": args,
                "run_as_admin": admin, "trainer_delay": delay, "trainer_ids": ids,
            }
            profiles.append(saved)
        game["profiles"] = profiles
        save_data(data)
        self._ok(profile=saved)

    def _api_profile_delete(self, body):
        gid = body.get("game_id")
        pid = str(body.get("profile_id") or "")
        data = load_data()
        game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
        if not game:
            return self._err("游戏不存在")
        profiles = [p for p in (game.get("profiles") or []) if isinstance(p, dict) and str(p.get("id") or "") != pid]
        if len(profiles) == len(game.get("profiles") or []):
            return self._err("启动方案不存在")
        game["profiles"] = profiles
        if str(game.get("active_profile_id") or "") == pid:
            game["active_profile_id"] = ""
        save_data(data)
        self._ok()

    def _api_profile_activate(self, body):
        gid = body.get("game_id")
        pid = str(body.get("profile_id") or "").strip()
        data = load_data()
        game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
        if not game:
            return self._err("游戏不存在")
        if pid in ("", "default"):
            game["active_profile_id"] = ""
            save_data(data)
            return self._ok(active_profile_id="")
        exists = any(isinstance(p, dict) and str(p.get("id") or "") == pid for p in (game.get("profiles") or []))
        if not exists:
            return self._err("启动方案不存在")
        game["active_profile_id"] = pid
        save_data(data)
        self._ok(active_profile_id=pid)

    def _api_pick_folder(self, body):
        initial = str(body.get("initial") or "").strip()
        path = pick_folder("选择存档文件夹", initial)
        self._ok(path=path or "")

    def _api_save_scan(self, body):
        gid = body.get("game_id")
        data = load_data()
        game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
        if not game:
            return self._err("游戏不存在")
        existing = {expand_save_spec(s, game).lower() for s in (game.get("save_paths") or []) if expand_save_spec(s, game)}
        cands = []
        for c in detect_save_candidates(game):
            if c["resolved"].lower() not in existing:
                cands.append(c)
        self._ok(candidates=cands)

    def _api_save_config(self, body):
        gid = body.get("game_id")
        data = load_data()
        game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
        if not game:
            return self._err("游戏不存在")
        paths_in = body.get("paths")
        if not isinstance(paths_in, list):
            return self._err("存档位置参数错误")
        paths = []
        for raw in paths_in:
            spec = str(raw or "").strip()
            if not spec:
                continue
            if len(spec) > 500:
                return self._err("存档路径太长了")
            p = expand_save_spec(spec, game)
            if not p:
                return self._err("存档路径写法无效：" + spec)
            if _is_dangerous_save_path(p):
                return self._err("不能把系统目录或整个磁盘当作存档位置：" + spec)
            if spec.lower() not in [x.lower() for x in paths]:
                paths.append(spec)
        if len(paths) > 8:
            return self._err("最多设置 8 个存档位置")
        game["save_paths"] = paths
        if "auto" in body:
            game["save_auto"] = bool(body.get("auto"))
        else:
            game["save_auto"] = bool(game.get("save_auto", True))
        save_data(data)
        self._ok(save_paths=paths, save_auto=game["save_auto"],
                save_resolved=resolve_save_paths(game))

    def _api_save_backup(self, body):
        gid = body.get("game_id")
        res = create_save_backup(gid, "manual")
        if not res.get("ok"):
            return self._err(res.get("error") or "备份失败")
        b = res.get("backup") or {}
        self._ok(backup=b, message=f"已备份 {b.get('file_count', 0)} 个文件")

    def _api_save_restore(self, body):
        gid = body.get("game_id")
        bid = body.get("backup_id")
        res = restore_save_backup(gid, bid)
        if not res.get("ok"):
            return self._err(res.get("error") or "恢复失败")
        pre = res.get("pre_restore") or {}
        self._ok(restored=res.get("restored", 0), pre_restore=pre,
                  message="存档已恢复，恢复前的存档已自动留了一份快照")

    def _api_save_backup_delete(self, body):
        res = delete_save_backup(body.get("game_id"), body.get("backup_id"))
        if not res.get("ok"):
            return self._err(res.get("error") or "删除失败")
        self._ok()

    def _api_save_restore_preview(self, body):
        res = preview_save_restore(body.get("game_id"), body.get("backup_id"))
        if not res.get("ok"):
            return self._err(res.get("error") or "无法预览恢复")
        self._ok(**{k: v for k, v in res.items() if k != "ok"})

    def _api_save_export(self, body):
        gid = body.get("game_id")
        bid = body.get("backup_id")
        data = load_data()
        game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
        if not game:
            return self._err("游戏不存在")
        fb = BASE / "save_exports"
        try:
            fb.mkdir(exist_ok=True)
        except Exception:
            fb = BASE
        dest = pick_folder("选择保存 ZIP 的文件夹", str(fb))
        if not dest:
            return self._ok(canceled=True)
        res = export_save_backup(gid, bid, dest)
        if not res.get("ok"):
            return self._err(res.get("error") or "导出失败")
        self._ok(path=res.get("path") or "", size=res.get("size") or 0,
                  message="已导出 ZIP：" + os.path.basename(res.get("path") or ""))

    def _api_save_import(self, body):
        gid = body.get("game_id")
        data = load_data()
        game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
        if not game:
            return self._err("游戏不存在")
        path = pick_file("选择要导入的存档 ZIP", "ZIP 压缩包|*.zip")
        if not path:
            return self._ok(canceled=True)
        res = import_save_zip(gid, path)
        if not res.get("ok"):
            return self._err(res.get("error") or "导入失败")
        self._ok(backup=res.get("backup"), message="存档 ZIP 已导入到备份记录，可以点“恢复这个备份”")

    def _api_profiles_export(self, body):
        gid = body.get("game_id")
        obj = export_profiles_data(gid)
        if obj is None:
            return self._err("游戏不存在")
        dest = pick_folder("选择保存启动方案 JSON 的文件夹", str(BASE))
        if not dest:
            return self._ok(canceled=True)
        try:
            safe = _safe_name_part(obj["game"]["name"], "游戏")
            path = Path(dest) / f"{safe}_启动方案.json"
            n = 1
            while path.exists():
                n += 1
                path = Path(dest) / f"{safe}_启动方案_{n}.json"
            path.write_text(json.dumps(obj, ensure_ascii=False, indent=2), encoding="utf-8")
            self._ok(path=str(path), message="已导出 " + str(len(obj.get("profiles") or [])) + " 套启动方案")
        except Exception as ex:
            self._err("导出方案失败：" + str(ex))

    def _api_profiles_import(self, body):
        gid = body.get("game_id")
        data = load_data()
        game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
        if not game:
            return self._err("游戏不存在")
        path = pick_file("选择启动方案 JSON 文件", "方案 JSON|*.json|所有文件|*.*")
        if not path:
            return self._ok(canceled=True)
        try:
            obj = json.loads(Path(path).read_text(encoding="utf-8-sig"))
        except Exception as ex:
            return self._err("读取 JSON 失败：" + str(ex))
        res = import_profiles_data(data, game, obj)
        if not res.get("ok"):
            return self._err(res.get("error") or "导入失败")
        save_data(data)
        msg = f"已导入 {res.get('added', 0)} 套启动方案"
        if res.get("missing_trainers"):
            msg += f"，有 {res['missing_trainers']} 个修改器没在本机找到"
        if res.get("skipped"):
            msg += f"，跳过 {res['skipped']} 套（重名或超过 12 套上限）"
        self._ok(**{k: v for k, v in res.items() if k != "ok"}, message=msg)

    def _api_trainer_launch(self, body):
        tid = body.get("trainer_id")
        data = load_data()
        tr = next((t for t in data.get("trainers", []) if t["id"] == tid), None)
        if not tr:
            return self._err("修改器不存在")
        if not tr.get("enabled", True):
            return self._err("这个修改器已停用，先在修改器页启用它")
        ok, err = launch_trainer_record(tr)
        if not ok:
            return self._err(err or "系统未能启动该修改器")
        msg = f"已启动 {tr['name']}"
        if str(tr.get("path") or "").lower().endswith(".ct"):
            msg = f"已用 Cheat Engine 打开 {tr['name']}"
        self._ok(message=msg)

    def _api_stop(self, body):
        gid = body.get("game_id")
        data = load_data()
        game = next((g for g in data.get("games", []) if g["id"] == gid), None)
        if not game:
            return self._err("游戏不存在")
        stop_game_process(game)
        self._ok(message=f"已尝试结束 {game['name']}")

    def _api_open_folder(self, body):
        gid = body.get("game_id")
        tid = body.get("trainer_id")
        data = load_data()
        if gid:
            game = next((g for g in data.get("games", []) if g["id"] == gid), None)
            if not game:
                return self._err("游戏不存在")
            target = str(Path(game["exe"]).parent)
        elif tid:
            tr = next((t for t in data.get("trainers", []) if t["id"] == tid), None)
            if not tr:
                return self._err("修改器不存在")
            target = str(Path(tr["path"]).parent)
        else:
            return self._err("缺少参数")
        if not os.path.isdir(target):
            return self._err("目录不存在")
        os.startfile(target)
        self._ok()

    def _api_update_game(self, body):
        gid = body.get("id")
        data = load_data()
        game = next((g for g in data.get("games", []) if g["id"] == gid), None)
        if not game:
            return self._err("游戏不存在")
        for key in ("name", "sub", "notes", "args"):
            if key in body:
                game[key] = str(body[key] or "").strip()
        if "favorite" in body:
            game["favorite"] = bool(body["favorite"])
        if "status" in body:
            st = str(body.get("status") or "").strip()
            game["status"] = st if st in ("playing", "completed", "onhold", "dropped") else ""
        if "rating" in body:
            try:
                game["rating"] = max(0, min(10, int(float(body.get("rating") or 0))))
            except Exception:
                game["rating"] = 0
        if "tags" in body:
            game["tags"] = normalize_tags(body.get("tags"))
        if "series" in body:
            game["series"] = str(body.get("series") or "").strip()[:60]
        if not game.get("name"):
            game["name"] = Path(game["exe"]).stem
        save_data(data)
        self._ok()

    def _api_add_game(self, body):
        path = str(body.get("path") or "").strip()
        if not path or not os.path.isfile(path):
            return self._err("文件不存在")
        data = load_data()
        if any(g.get("exe", "").lower() == path.lower() for g in data.get("games", [])):
            return self._err("这款游戏已经在列表里了")
        name = str(body.get("name") or "").strip() or Path(path).stem
        source = None
        source_warning = ""
        post_id = _123zyk_post_id(body.get("source_post_id") or body.get("source_url") or "")
        if post_id:
            try:
                parsed = _123zyk_fetch_post(post_id)
                source = _source_record(parsed)
                if not str(body.get("name") or "").strip() and parsed.get("name_zh"):
                    name = parsed["name_zh"]
            except Exception as ex:
                source_warning = "已添加游戏，但读取 ffeus 资源库资料失败：" + str(ex)[:80]
                log("add_game source error: " + traceback.format_exc().splitlines()[-1])
        gid = "g_" + secrets.token_hex(4)
        color = PALETTE[len(data["games"]) % len(PALETTE)]
        data.setdefault("games", []).append(
            {
                "id": gid,
                "name": name,
                "sub": str(body.get("sub") or "").strip(),
                "exe": path,
                "args": "",
                "run_names": [],
                "icon": "",
                "color": color,
                "size_gb": (source or {}).get("size_gb") if source else None,
                "favorite": False,
                "notes": str(body.get("notes") or "").strip(),
                "last_played": None,
                "play_count": 0,
                "play_seconds": 0,
                "steam_appid": None,
                "steam": None,
                "cover": "",
                "hero": "",
                "cover_custom": "",
                "hero_custom": False,
                "cover_ts": 0,
                "hero_ts": 0,
                "source": source,
            }
        )
        save_data(data)
        self._ok(id=gid, name=name, source_warning=source_warning)

    def _api_remove_game(self, body):
        gid = body.get("id")
        clean_trainers = bool(body.get("clean_trainers"))
        clean_covers = bool(body.get("clean_covers", True))
        clean_backups = bool(body.get("clean_backups"))
        delete_saves = bool(body.get("delete_saves"))
        data = load_data()
        before = len(data.get("games", []))
        game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
        data["games"] = [g for g in data.get("games", []) if g.get("id") != gid]
        if len(data["games"]) == before:
            return self._err("游戏不存在")
        removed_trainers = 0
        if clean_trainers:
            kept_trainers = []
            for t in data.get("trainers", []):
                if t.get("game_id") == gid:
                    removed_trainers += 1
                else:
                    kept_trainers.append(t)
            data["trainers"] = kept_trainers
        else:
            for t in data.get("trainers", []):
                if t.get("game_id") == gid:
                    t["game_id"] = None
        save_data(data)
        # 可选：清理该游戏的封面缓存文件（默认清理，但只删应用缓存，不动游戏本体）
        if clean_covers and game:
            for fn in (f"{gid}.jpg", f"{gid}_hero.jpg"):
                try:
                    (COVER_DIR / fn).unlink(missing_ok=True)
                except Exception:
                    pass
            try:
                for f in COVER_DIR.glob(f"{gid}_custom.*"):
                    f.unlink(missing_ok=True)
            except Exception:
                pass
            try:
                for f in ICON_DIR.glob(f"{gid}.*"):
                    f.unlink(missing_ok=True)
            except Exception:
                pass
        backup_removed = False
        if clean_backups:
            folder = SAVE_BACKUP_DIR / _safe_component(str(gid or ""))
            try:
                if folder.is_dir():
                    shutil.rmtree(folder, ignore_errors=True)
                    backup_removed = True
            except Exception:
                pass
        deleted_saves = 0
        if delete_saves and game:
            deleted_saves = delete_game_save_files(game)
        self._ok(
            removed_trainers=removed_trainers,
            backup_removed=backup_removed,
            deleted_saves=deleted_saves,
            message="已从游戏库移除（游戏本体文件保留在磁盘，不会自动删除）",
        )

    def _api_clean_missing(self, body):
        """清理已失效（exe 不在硬盘上）的游戏条目，只移除列表记录，不动硬盘文件。"""
        data = load_data()
        wanted_ids = body.get("ids")
        wanted_ids = {str(x) for x in wanted_ids} if isinstance(wanted_ids, list) and wanted_ids else None
        removed = []
        kept = []
        for g in data.get("games", []):
            gid = g.get("id") or ""
            exe = str(g.get("exe") or "")
            if wanted_ids is not None and gid not in wanted_ids:
                kept.append(g)
                continue
            if exe and os.path.isfile(exe):
                kept.append(g)
            else:
                removed.append(g)
        if not removed:
            return self._ok(removed=0, names=[], id="")
        removed_ids = {g.get("id") for g in removed}
        data["games"] = kept
        for t in data.get("trainers", []):
            if t.get("game_id") in removed_ids:
                t["game_id"] = None
        save_data(data)
        for g in removed:
            gid = g.get("id") or ""
            if not gid:
                continue
            for fn in (f"{gid}.jpg", f"{gid}_hero.jpg"):
                try:
                    (COVER_DIR / fn).unlink(missing_ok=True)
                except Exception:
                    pass
            try:
                for f in COVER_DIR.glob(f"{gid}_custom.*"):
                    f.unlink(missing_ok=True)
            except Exception:
                pass
        self._ok(removed=len(removed), names=[g.get("name") or "" for g in removed], id="")

    def _api_add_trainer(self, body):
        path = str(body.get("path") or "").strip()
        if not path or not os.path.isfile(path):
            return self._err("文件不存在")
        if not path.lower().endswith((".exe", ".ct")):
            return self._err("修改器只支持 .exe 程序或 .ct 的 Cheat Engine 脚本")
        data = load_data()
        if any(t.get("path", "").lower() == path.lower() for t in data.get("trainers", [])):
            return self._err("这个修改器已经在列表里了")
        game_id = body.get("game_id") or None
        valid_ids = {g["id"] for g in data.get("games", [])}
        if game_id not in valid_ids:
            game_id = None
        name = str(body.get("name") or "").strip() or Path(path).stem
        tid = "t_" + secrets.token_hex(4)
        next_order = 0
        for t in data.get("trainers", []):
            try:
                next_order = max(next_order, int(t.get("sort_order", 0)) + 1)
            except Exception:
                next_order += 1
        rec = normalize_trainer({
            "id": tid, "name": name, "path": path, "game_id": game_id,
            "version": body.get("version") or "", "source": body.get("source") or "",
            "tags": body.get("tags") or [], "favorite": bool(body.get("favorite")),
            "enabled": bool(body.get("enabled", True)), "notes": body.get("notes") or "",
            "sort_order": next_order,
        }, next_order)
        data.setdefault("trainers", []).append(rec)
        save_data(data)
        self._ok(id=tid)

    def _api_update_trainer(self, body):
        tid = body.get("id")
        data = load_data()
        tr = next((t for t in data.get("trainers", []) if t["id"] == tid), None)
        if not tr:
            return self._err("修改器不存在")
        if "name" in body:
            nm = str(body["name"] or "").strip()
            if nm:
                tr["name"] = nm[:80]
        if "game_id" in body:
            gid = body["game_id"] or None
            valid_ids = {g["id"] for g in data.get("games", [])}
            tr["game_id"] = gid if gid in valid_ids else None
        for key in ("version", "source", "notes"):
            if key in body:
                tr[key] = str(body[key] or "").strip()[:300]
        if "tags" in body:
            tr["tags"] = normalize_tags(body.get("tags"))
        if "favorite" in body:
            tr["favorite"] = bool(body.get("favorite"))
        if "enabled" in body:
            tr["enabled"] = bool(body.get("enabled"))
        save_data(data)
        self._ok()

    def _api_remove_trainer(self, body):
        tid = body.get("id")
        data = load_data()
        before = len(data.get("trainers", []))
        data["trainers"] = [t for t in data.get("trainers", []) if t["id"] != tid]
        if len(data["trainers"]) == before:
            return self._err("修改器不存在")
        save_data(data)
        self._ok()

    def _api_trainer_reorder(self, body):
        ids = body.get("ids")
        if not isinstance(ids, list):
            return self._err("缺少排序列表")
        data = load_data()
        trainers = data.get("trainers", [])
        by_id = {t.get("id"): t for t in trainers}
        ordered = []
        seen = set()
        for tid in ids:
            t = by_id.get(str(tid or ""))
            if t and t.get("id") not in seen:
                ordered.append(t)
                seen.add(t.get("id"))
        for t in trainers:
            if t.get("id") not in seen:
                ordered.append(t)
        for idx, t in enumerate(ordered):
            t["sort_order"] = idx
        data["trainers"] = ordered
        save_data(data)
        self._ok(count=len(ordered))

    def _api_trainer_import_folder(self, body):
        folder = str(body.get("path") or "").strip()
        if not folder:
            folder = pick_folder("选择修改器文件夹", "") or ""
        if not folder or not os.path.isdir(folder):
            return self._ok(canceled=True) if not folder else self._err("文件夹不存在")
        data = load_data()
        added = register_trainers_from_dir(data, folder, source_name=Path(folder).name)
        if added:
            save_data(data)
        if not added:
            return self._ok(added=0, names=[], message="这个文件夹里没有找到新的 .exe / .ct 修改器")
        self._ok(added=len(added), names=[t.get("name") for t in added],
                  message=f"已导入 {len(added)} 个修改器")

    def _api_trainer_import_finalize(self, body):
        import_id = str(body.get("import_id") or "").strip().lower()
        if not re.match(r"^[0-9a-f]{8}$", import_id):
            return self._err("导入编号无效")
        folder = TRAINER_LIB_DIR / ("drop_" + import_id)
        if not folder.is_dir():
            return self._err("没有找到上传的修改器文件")
        data = load_data()
        src_name = str(body.get("source_name") or "").strip() or "拖入的修改器"
        added = register_trainers_from_dir(data, folder, source_name=src_name)
        if not added:
            shutil.rmtree(folder, ignore_errors=True)
            return self._ok(added=0, names=[], message="没有找到可导入的 .exe / .ct 修改器")
        save_data(data)
        self._ok(added=len(added), names=[t.get("name") for t in added],
                  message=f"已导入 {len(added)} 个修改器")

    def _api_trainer_import_zip_raw(self, parsed):
        try:
            qs = urllib.parse.parse_qs(parsed.query)
            raw_name = urllib.parse.unquote((qs.get("name") or ["trainer.zip"])[0])
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if length <= 0:
                self._err("空文件")
                return
            if length > 300 * 1024 * 1024:
                self._err("ZIP 太大（超过 300 MB）")
                return
            token = secrets.token_hex(3)
            stem = _safe_name_part(Path(raw_name).stem or "trainer", "trainer")
            TRAINER_LIB_DIR.mkdir(parents=True, exist_ok=True)
            tmp_zip = TRAINER_LIB_DIR / (".upload_" + token + ".zip")
            dest = TRAINER_LIB_DIR / (stem + "_" + token)
            remaining = length
            with open(tmp_zip, "wb") as f:
                while remaining > 0:
                    chunk = self.rfile.read(min(256 * 1024, remaining))
                    if not chunk:
                        break
                    f.write(chunk)
                    remaining -= len(chunk)
            if remaining > 0:
                tmp_zip.unlink(missing_ok=True)
                self._err("上传中断，文件不完整")
                return
            if not zipfile.is_zipfile(tmp_zip):
                tmp_zip.unlink(missing_ok=True)
                self._err("这不是一个有效的 ZIP 文件")
                return
            dest.mkdir(parents=True, exist_ok=True)
            try:
                with zipfile.ZipFile(tmp_zip, "r") as zf:
                    _safe_extract_zip(zf, dest, max_files=1500, max_bytes=300 * 1024 * 1024)
            except (zipfile.BadZipFile, ValueError) as ex:
                shutil.rmtree(dest, ignore_errors=True)
                self._err(str(ex) or "解压 ZIP 失败")
                return
            finally:
                tmp_zip.unlink(missing_ok=True)
            data = load_data()
            added = register_trainers_from_dir(data, dest, source_name=Path(raw_name).stem or stem)
            if not added:
                shutil.rmtree(dest, ignore_errors=True)
                self._ok(added=0, names=[], message="ZIP 里没有找到 .exe 或 .ct 修改器")
                return
            save_data(data)
            self._ok(added=len(added), names=[t.get("name") for t in added],
                      message=f"已导入 {len(added)} 个修改器")
        except Exception as ex:
            log("trainer_import_zip_raw error: " + traceback.format_exc())
            self._err("导入 ZIP 失败：" + str(ex), 500)

    def _api_trainer_import_file_raw(self, parsed):
        try:
            qs = urllib.parse.parse_qs(parsed.query)
            import_id = urllib.parse.unquote((qs.get("import_id") or [""])[0]).strip().lower()
            rel = urllib.parse.unquote((qs.get("rel") or [""])[0]).replace("\\", "/")
            if not re.match(r"^[0-9a-f]{8}$", import_id):
                self._err("导入编号无效")
                return
            parts = [p for p in rel.split("/") if p not in ("", ".")]
            if not parts or any(p == ".." for p in parts) or re.match(r"^[A-Za-z]:", rel) or rel.startswith("/"):
                self._err("文件路径不安全")
                return
            ext = os.path.splitext(parts[-1])[1].lower()
            allowed = {".exe", ".ct", ".txt", ".md", ".ini", ".pdf", ".url", ".rtf", ".doc", ".docx"}
            try:
                length = int(self.headers.get("Content-Length") or 0)
            except ValueError:
                length = 0
            if ext not in allowed or length <= 0 or length > 80 * 1024 * 1024:
                # 不接收的文件类型直接丢弃，避免拖一整个大目录把磁盘写满
                remaining = max(0, min(length, 200 * 1024 * 1024))
                while remaining > 0:
                    chunk = self.rfile.read(min(256 * 1024, remaining))
                    if not chunk:
                        break
                    remaining -= len(chunk)
                self._ok(skipped=True)
                return
            root = TRAINER_LIB_DIR / ("drop_" + import_id)
            target = (root / Path(*parts)).resolve()
            if root.resolve() not in target.parents:
                self._err("文件路径不安全")
                return
            target.parent.mkdir(parents=True, exist_ok=True)
            remaining = length
            with open(target, "wb") as f:
                while remaining > 0:
                    chunk = self.rfile.read(min(256 * 1024, remaining))
                    if not chunk:
                        break
                    f.write(chunk)
                    remaining -= len(chunk)
            self._ok(ok=True, path=str(target))
        except Exception as ex:
            log("trainer_import_file_raw error: " + traceback.format_exc())
            self._err("上传失败：" + str(ex), 500)

    def _api_cheat_engine_pick(self, body):
        path = pick_file("选择 Cheat Engine 主程序（Cheat Engine.exe / cheatengine-x86_64.exe）", "可执行文件|*.exe|所有文件|*.*")
        if not path:
            return self._ok(canceled=True)
        if not path.lower().endswith(".exe") or not os.path.isfile(path):
            return self._err("请选择 Cheat Engine 的 .exe 文件")
        data = load_data()
        settings = data.get("settings") if isinstance(data.get("settings"), dict) else {}
        settings["cheat_engine_path"] = path
        data["settings"] = settings
        save_data(data)
        self._ok(path=path, message="Cheat Engine 路径已保存")

    def _api_save_filter(self, body):
        name = str(body.get("name") or "").strip()[:24]
        if not name:
            return self._err("给筛选起个名字吧")
        data = load_data()
        settings = data.get("settings") if isinstance(data.get("settings"), dict) else {}
        filters = settings.get("saved_filters") if isinstance(settings.get("saved_filters"), list) else []
        rec = {
            "id": "sf_" + secrets.token_hex(3), "name": name,
            "filter": str(body.get("filter") or "all"),
            "sort": str(body.get("sort") or "default"),
            "query": str(body.get("query") or "")[:120],
        }
        filters = [f for f in filters if isinstance(f, dict) and str(f.get("name") or "").lower() != name.lower()]
        filters.append(rec)
        settings["saved_filters"] = filters[-20:]
        data["settings"] = settings
        save_data(data)
        self._ok(filter=rec)

    def _api_save_filter_delete(self, body):
        fid = str(body.get("id") or "").strip()
        data = load_data()
        settings = data.get("settings") if isinstance(data.get("settings"), dict) else {}
        filters = settings.get("saved_filters") if isinstance(settings.get("saved_filters"), list) else []
        new_filters = [f for f in filters if isinstance(f, dict) and str(f.get("id") or "") != fid]
        if len(new_filters) == len(filters):
            return self._err("保存的筛选不存在")
        settings["saved_filters"] = new_filters
        data["settings"] = settings
        save_data(data)
        self._ok()

    def _api_cache_stats(self, body):
        self._ok(stats=cache_stats())

    def _api_cache_clean(self, body):
        try:
            res = clean_cache_files()
            self._ok(removed=res.get("removed", 0), freed_bytes=res.get("freed_bytes", 0),
                     stats=res.get("stats") or {},
                     message=f"已清理 {res.get('removed', 0)} 个未使用的封面/图标缓存文件")
        except Exception as ex:
            self._err("清理缓存失败：" + str(ex))

    def _api_pick_exe(self, body):
        kind = body.get("kind") or "game"
        if kind == "trainer":
            path = pick_file("选择修改器程序或 CE 脚本", "修改器|*.exe;*.ct|可执行文件|*.exe|Cheat Engine 脚本|*.ct|所有文件|*.*")
        else:
            path = pick_file("选择游戏主程序（.exe）", "可执行文件|*.exe|所有文件|*.*")
        self._ok(path=path or "")

    # ---------- 游戏库体检与清理 ----------
    def _api_health_scan(self, body):
        try:
            self._ok(report=library_health())
        except Exception as ex:
            log("health_scan error: " + traceback.format_exc())
            self._err("体检失败：" + str(ex))

    def _api_health_fix(self, body):
        action = str(body.get("action") or "").strip()
        ids = body.get("ids") if isinstance(body.get("ids"), list) else None
        try:
            res = health_fix(action, ids)
        except Exception as ex:
            log("health_fix error: " + traceback.format_exc())
            return self._err("清理失败：" + str(ex))
        if not res.get("ok"):
            return self._err(res.get("error") or "清理失败")
        self._ok(removed=res.get("removed", 0), freed_bytes=res.get("freed_bytes", 0),
                 message=res.get("message") or "已处理", report=library_health())

    def _api_relocate_game(self, body):
        gid = body.get("game_id")
        path = body.get("path")
        if not gid:
            return self._err("缺少游戏 ID")
        if not path:
            # 由后端直接弹出文件选择框，前端只需要传 game_id
            path = pick_file("重新定位游戏主程序（找到游戏文件夹里的 .exe）", "可执行文件|*.exe|所有文件|*.*")
            if not path:
                return self._ok(canceled=True)
        ok, msg = relocate_game_record(str(gid), str(path))
        if not ok:
            return self._err(msg)
        self._ok(message=msg, path=path, canceled=False)

    # ---------- P2：快捷方式 / 系统集成 ----------
    def _api_integration_info(self, body):
        try:
            self._ok(info=shortcuts_info())
        except Exception as ex:
            log("integration_info error: " + traceback.format_exc())
            self._err("读取快捷方式信息失败：" + str(ex))

    def _api_shortcut_desktop(self, body):
        gid = body.get("game_id")
        data = load_data()
        game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
        if not game:
            return self._err("游戏不存在")
        ok, msg = create_desktop_shortcut(game)
        if not ok:
            return self._err(msg)
        self._ok(message=msg, path=get_desktop_dir())

    def _api_shortcuts_steam_apply(self, body):
        gids = [str(x) for x in (body.get("game_ids") or []) if str(x or "").strip()]
        users = [str(x) for x in (body.get("users") or []) if str(x or "").strip()]
        if not gids:
            return self._err("请至少勾选一款要添加到 Steam 的游戏")
        if not users:
            return self._err("请至少勾选一个 Steam 账号")
        if _steam_process_running():
            return self._err("Steam 正在运行。请先完全退出 Steam（包括右下角托盘），再回来生成快捷方式")
        data = load_data()
        by_id = {str(g.get("id")): g for g in data.get("games") or [] if isinstance(g, dict)}
        lib_roots = _steam_library_roots() if find_steam_root() else []
        games = []
        skipped_steam = 0
        for gid in gids:
            g = by_id.get(gid)
            if not g:
                continue
            if g.get("steam_appid") and (not lib_roots or _game_in_steam_library(g, lib_roots)):
                skipped_steam += 1
                continue
            games.append(g)
        if not games:
            return self._err("选择的游戏都在 Steam 库里安装，或者已经不存在；Steam 快捷方式只用于非 Steam 游戏")
        allow_ids = {str(g.get("id") or "") for g in games if g.get("steam_appid")}
        user_map = {u["user"]: u for u in find_steam_shortcut_files()}
        targets = [user_map[u] for u in users if u in user_map]
        if not targets:
            return self._err("没有找到所选的 Steam 账号目录，请刷新后重试")
        results = []
        ok_count = 0
        total_added = total_updated = 0
        for t in targets:
            try:
                res = apply_steam_shortcuts(t["path"], games, allow_steam_appids=allow_ids)
            except Exception as ex:
                log("steam shortcuts error: " + traceback.format_exc())
                res = {"ok": False, "error": str(ex), "added": 0, "updated": 0}
            item = {"user": t["user"], "label": t["label"], **res}
            if res.get("ok"):
                ok_count += 1
                total_added += int(res.get("added") or 0)
                total_updated += int(res.get("updated") or 0)
            results.append(item)
        if not ok_count:
            detail = next((r.get("error") for r in results if r.get("error")), "写入失败")
            return self._err("生成 Steam 快捷方式失败：" + str(detail))
        msg = f"已写入 {ok_count} 个 Steam 账号：新增 {total_added} 个、更新 {total_updated} 个快捷方式"
        if skipped_steam:
            msg += f"（跳过 {skipped_steam} 个 Steam 库内游戏）"
        if ok_count < len(results):
            msg += f"；另有 {len(results) - ok_count} 个账号失败"
        self._ok(results=results, message=msg)

    def _api_autostart_set(self, body):
        enabled = bool(body.get("enabled"))
        ok, msg = set_autostart(enabled)
        if not ok:
            return self._err(msg)
        self._ok(enabled=get_autostart(), message=msg)

    def _api_tray_set(self, body):
        enabled = bool(body.get("enabled"))
        if enabled:
            port = self.server.server_address[1]
            ok, msg = start_tray(f"http://127.0.0.1:{port}/")
            if not ok:
                return self._err(msg)
        else:
            ok, msg = stop_tray()
            if not ok:
                return self._err(msg)
        data = load_data()
        data.setdefault("settings", {})["tray_enabled"] = enabled
        save_data(data)
        self._ok(enabled=enabled, running=tray_running(), message=msg)

    # ---------- P2：多端同步与方案码 ----------
    def _api_sync_settings_save(self, body):
        ok, msg = save_sync_settings(body or {})
        if not ok:
            return self._err(msg)
        self._ok(message=msg, config=sync_public())

    def _api_sync_status(self, body):
        try:
            self._ok(status=sync_status())
        except Exception as ex:
            log("sync_status error: " + traceback.format_exc())
            self._err("检查同步状态失败：" + str(ex))

    def _api_sync_upload(self, body):
        ok, msg, extra = sync_upload(bool((body or {}).get("confirm_overwrite")))
        self._ok(success=ok, message=msg, needs_confirm=bool((extra or {}).get("needs_confirm")),
                 detail=extra or {}, status=(sync_status() if ok else None))

    def _api_sync_download(self, body):
        ok, msg, extra = sync_download(bool((body or {}).get("confirm_overwrite")))
        if ok:
            self._ok(success=True, message=msg, needs_confirm=False, detail=extra or {}, status=sync_status())
        else:
            self._ok(success=False, message=msg, needs_confirm=bool((extra or {}).get("needs_confirm")),
                     detail=extra or {}, status=None)

    def _api_share_code_export(self, body):
        try:
            self._ok(**build_share_code())
        except Exception as ex:
            log("share export error: " + traceback.format_exc())
            self._err("生成方案码失败：" + str(ex))

    def _api_share_code_preview(self, body):
        ok, msg, preview = share_code_preview((body or {}).get("code"))
        if not ok:
            return self._err(msg)
        self._ok(preview=preview)

    def _api_share_code_import(self, body):
        ok, msg, summary = share_code_import((body or {}).get("code"))
        if not ok:
            return self._err(msg)
        self._ok(message=msg, summary=summary or {})

    # ---------- 自动扫描 ----------
    def _api_scan_start(self, body):
        fixed = fixed_drives()
        drives = body.get("drives")
        roots = []
        if drives:
            for d in drives:
                d = str(d).strip().upper()
                if len(d) == 1:
                    d += ":"
                root = d if d.endswith("\\") else d + "\\"
                if root in fixed:
                    roots.append(root)
        else:
            roots = list(fixed)
        if not roots:
            return self._err("没有可扫描的磁盘")
        # 全盘扫描时顺带浅扫桌面和下载目录（找新游戏和修改器）
        try:
            home = Path.home()
            for extra in (home / "Desktop", home / "Downloads"):
                if extra.is_dir():
                    ex = os.path.normpath(str(extra)) + "\\"
                    if ex not in roots:
                        roots.append(ex)
        except Exception:
            pass
        jid = job_create("scan")
        threading.Thread(target=run_scan_job, args=(jid, roots), daemon=True).start()
        self._ok(job_id=jid)

    def _api_scan_add(self, body):
        games_in = body.get("games") or []
        trainers_in = body.get("trainers") or []
        data = load_data()
        existing_exes = {os.path.normcase(g.get("exe", "")) for g in data.get("games", [])}
        existing_tpaths = {os.path.normcase(t.get("path", "")) for t in data.get("trainers", [])}
        existing_by_name = {}
        for g in data.get("games", []):
            nk_name = norm_game_name(g.get("name", ""))
            if nk_name and nk_name not in existing_by_name:
                existing_by_name[nk_name] = g
        added_pairs = []
        added_ids = []
        skipped = 0
        for item in games_in:
            try:
                exe = str(item.get("exe") or "").strip()
                if not exe or not os.path.isfile(exe):
                    skipped += 1
                    continue
                nk = os.path.normcase(exe)
                if nk in existing_exes:
                    skipped += 1
                    continue
                name = str(item.get("name") or "").strip() or Path(exe).stem
                try:
                    sz = float(item.get("size_gb")) if item.get("size_gb") is not None else None
                except Exception:
                    sz = None
                aid = item.get("steam_appid")
                try:
                    aid = int(aid) if aid else None
                except Exception:
                    aid = None

                # 同名 / 同 Steam AppID 的旧条目：文件还在就视为重复副本跳过；文件已失效就修复它，不再新增重复卡片
                reuse = None
                conflict_valid = False
                name_key = norm_game_name(name)
                for g in data.get("games", []):
                    g_exe = g.get("exe") or ""
                    same_game = False
                    if aid and g.get("steam_appid"):
                        try:
                            if int(g["steam_appid"]) == aid:
                                same_game = True
                        except Exception:
                            pass
                    if name_key and norm_game_name(g.get("name", "")) == name_key:
                        same_game = True
                    if not same_game:
                        continue
                    if g_exe and os.path.isfile(g_exe):
                        conflict_valid = True
                        break
                    if reuse is None:
                        reuse = g
                if conflict_valid:
                    skipped += 1
                    continue

                if reuse is not None:
                    reuse["exe"] = exe
                    if sz is not None:
                        reuse["size_gb"] = sz
                    if aid:
                        reuse["steam_appid"] = aid
                    existing_exes.add(nk)
                    added_pairs.append((reuse, bool(item.get("auto_name", True))))
                    added_ids.append(reuse["id"])
                    continue

                gid = "g_" + secrets.token_hex(4)
                rec = {
                    "id": gid,
                    "name": name,
                    "sub": "",
                    "exe": exe,
                    "args": "",
                    "run_names": [],
                    "icon": "",
                    "color": PALETTE[len(data["games"]) % len(PALETTE)],
                    "size_gb": sz,
                    "favorite": False,
                    "notes": "",
                    "last_played": None,
                    "play_count": 0,
                    "play_seconds": 0,
                    "steam_appid": aid,
                    "steam": None,
                    "cover": "",
                    "hero": "",
                    "cover_custom": "",
                    "hero_custom": False,
                    "cover_ts": 0,
                    "hero_ts": 0,
                }
                data["games"].append(rec)
                added_pairs.append((rec, bool(item.get("auto_name", True))))
                added_ids.append(gid)
            except Exception:
                log("scan_add item error: " + traceback.format_exc())
                skipped += 1
        added_trainers = 0
        valid_ids = {g["id"] for g in data.get("games", [])}
        for item in trainers_in:
            try:
                path = str(item.get("path") or "").strip()
                if not path or not os.path.isfile(path):
                    continue
                nk = os.path.normcase(path)
                if nk in existing_tpaths:
                    continue
                existing_tpaths.add(nk)
                gid_link = item.get("game_id") or None
                if gid_link not in valid_ids:
                    gid_link = None
                tid = "t_" + secrets.token_hex(4)
                data.setdefault("trainers", []).append({
                    "id": tid,
                    "name": str(item.get("name") or "").strip() or Path(path).stem,
                    "path": path,
                    "game_id": gid_link,
                })
                added_trainers += 1
            except Exception:
                log("scan_add trainer error: " + traceback.format_exc())
        save_data(data)

        # 并行补全 Steam 信息与封面
        enriched = 0
        if added_pairs:
            def work(pair):
                rec, auto_name = pair
                g = copy.deepcopy(rec)
                try:
                    ok, _msg = sync_game_steam(g, force=True, rename=auto_name)
                except Exception:
                    log("scan_add enrich error: " + traceback.format_exc().splitlines()[-1])
                    ok = False
                return g if ok else None

            try:
                with ThreadPoolExecutor(max_workers=min(3, len(added_pairs))) as ex:
                    results = list(ex.map(work, added_pairs))
            except Exception:
                log("scan_add pool error: " + traceback.format_exc())
                results = []
            fresh = load_data()
            by_id = {g["id"]: g for g in fresh.get("games", [])}
            for res_g in results:
                if not res_g:
                    continue
                tgt = by_id.get(res_g["id"])
                if not tgt:
                    continue
                for k in ("name", "steam_appid", "steam", "cover", "hero", "cover_ts", "hero_ts", "steam_synced_at",
                          "cover_custom", "hero_custom", "cover_source", "source", "size_gb"):
                    if k in res_g:
                        tgt[k] = res_g[k]
                enriched += 1
            save_data(fresh)
        self._ok(added=len(added_ids), trainers_added=added_trainers, enriched=enriched, skipped=skipped)

    # ---------- ffeus 资源库联动 ----------
    def _api_source_search(self, body):
        query = str(body.get("query") or "").strip()
        if not query:
            return self._err("请输入游戏名")
        try:
            results = _123zyk_search(query, limit=8)
        except Exception as ex:
            log("source_search error: " + traceback.format_exc())
            return self._err("连接 ffeus 资源库失败，请检查网络后重试：" + str(ex)[:80])
        self._ok(results=results)

    def _api_source_apply(self, body):
        gid = body.get("game_id")
        post_id = _123zyk_post_id(body.get("post_id") or body.get("url") or "")
        if not post_id:
            return self._err("缺少 ffeus 资源库页面编号")
        data = load_data()
        game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
        if not game:
            return self._err("游戏不存在")
        try:
            parsed = _123zyk_fetch_post(post_id)
        except Exception as ex:
            log("source_apply error: " + traceback.format_exc())
            return self._err("读取 ffeus 资源库页面失败：" + str(ex)[:80])
        res = apply_123zyk_to_game(game, parsed, force_cover=bool(body.get("force_cover")))
        save_data(data)
        name = game.get("name") or "游戏"
        if res.get("cover_ok"):
            msg = f"已用 ffeus 资源库资料补全「{name}」的封面和简介"
        elif res.get("custom_kept"):
            msg = f"已用 ffeus 资源库补全「{name}」的资料（保留了你的自定义封面）"
        else:
            msg = f"已用 ffeus 资源库补全「{name}」的资料"
        self._ok(game_id=gid, source=game.get("source"), cover=game.get("cover"),
                  cover_ok=bool(res.get("cover_ok")), custom_kept=bool(res.get("custom_kept")), message=msg)

    def _api_source_check(self, body):
        game_id = body.get("game_id") or None
        try:
            res = check_123zyk_updates(game_id)
        except Exception as ex:
            log("source_check error: " + traceback.format_exc())
            return self._err("检查更新失败：" + str(ex)[:80])
        updated = res.get("updated") or []
        errors = res.get("errors") or []
        if game_id:
            if res.get("update_available"):
                msg = "资源页有更新，可以点「重新获取资料」刷新；也可以先去原页面看看"
            elif errors:
                msg = "检查失败：" + errors[0]
            else:
                msg = "已是最新，没有发现资源页改动"
        else:
            if res.get("checked", 0) <= 0 and errors:
                msg = "检查失败：" + errors[0]
            elif updated:
                msg = f"检查了 {res.get('checked', 0)} 款，发现 {len(updated)} 款资源页有更新：" + "、".join(updated[:4]) + ("…" if len(updated) > 4 else "")
            elif errors:
                msg = f"检查了 {res.get('checked', 0)} 款，没有发现更新；{len(errors)} 款读取失败"
            else:
                msg = f"检查了 {res.get('checked', 0)} 款，都是最新的"
        self._ok(message=msg, **res)

    def _api_source_ack(self, body):
        gid = body.get("game_id")
        data = load_data()
        game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
        if not game:
            return self._err("游戏不存在")
        src = game.get("source")
        if not isinstance(src, dict) or src.get("provider") != "123zyk":
            return self._err("这款游戏还没有关联 ffeus 资源库页面")
        src["ack_modified_ts"] = float(src.get("latest_modified_ts") or src.get("modified_ts") or 0)
        src["ack_version"] = str(src.get("latest_version") or src.get("version") or "")
        src["update_available"] = False
        game["source"] = src
        save_data(data)
        self._ok(message="好的，这次更新先忽略；下次资源页再改动时还会提醒")

    def _api_apply_launch_note(self, body):
        gid = body.get("game_id")
        data = load_data()
        game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
        if not game:
            return self._err("游戏不存在")
        exe = str(game.get("exe") or "")
        if not exe or not os.path.isfile(exe):
            return self._err("游戏主程序不存在，请先重新定位")
        root = compute_game_root(os.path.dirname(exe))
        info = find_launch_note_info(root, preferred_exe=exe, use_cache=False)
        if not info.get("found"):
            return self._err("没有在游戏目录里找到“游戏启动说明”")
        suggested = str(info.get("exe") or "")
        if not suggested or not os.path.isfile(suggested):
            return self._err("说明了启动文件，但在游戏目录里没找到对应的 .exe")
        if not _is_within_dir(suggested, root):
            return self._err("说明里的启动文件不在游戏目录内，已拒绝修改")
        if os.path.normcase(os.path.abspath(suggested)) == os.path.normcase(os.path.abspath(exe)):
            return self._ok(message="当前启动程序就是“游戏启动说明”里写的文件", exe=exe)
        game["exe"] = suggested
        game["root_dir"] = ""
        save_data(data)
        try:
            with _LAUNCH_NOTE_LOCK:
                for k in list(_LAUNCH_NOTE_CACHE.keys()):
                    if k[0] == os.path.normcase(root):
                        _LAUNCH_NOTE_CACHE.pop(k, None)
        except Exception:
            pass
        self._ok(exe=suggested, message="已改成“游戏启动说明”里写的启动程序：" + os.path.basename(suggested))

    # ---------- Steam 信息 / 封面 ----------
    def _api_steam_sync(self, body):
        gid = body.get("game_id")
        data = load_data()
        game = next((g for g in data.get("games", []) if g["id"] == gid), None)
        if not game:
            return self._err("游戏不存在")
        ok, msg = sync_game_steam(game, force=True, rename=bool(body.get("rename")))
        if not ok:
            return self._err(msg or "没有找到对应的 Steam 条目")
        save_data(data)
        self._ok(message=msg or "已同步封面与信息", steam=game.get("steam"), cover=game.get("cover"))

    def _api_steam_sync_all(self, body):
        missing_only = bool(body.get("missing_only", True))
        data = load_data()
        targets = [
            g for g in data.get("games", [])
            if (not missing_only) or (not g.get("cover")) or (not g.get("steam"))
            or ((not g.get("steam_appid")) and not g.get("cover_custom"))
        ]
        if not targets:
            return self._ok(job_id=None, total=0, message="所有游戏都已有封面")
        jid = job_create("sync")
        job_update(jid, total=len(targets), done=0, synced=0, failed=[], current="")

        def worker():
            synced = 0
            failed = []
            done = 0

            def work(g):
                g2 = copy.deepcopy(g)
                try:
                    ok, _msg = sync_game_steam(g2, force=not bool(g.get("cover")), rename=False)
                except Exception:
                    ok = False
                return g2 if ok else None

            try:
                with ThreadPoolExecutor(max_workers=3) as ex:
                    futs = {ex.submit(work, g): g for g in targets}
                    for fut in as_completed(futs):
                        src_g = futs[fut]
                        done += 1
                        try:
                            res_g = fut.result()
                        except Exception:
                            res_g = None
                        if res_g:
                            fresh = load_data()
                            tgt = next((x for x in fresh.get("games", []) if x["id"] == res_g["id"]), None)
                            if tgt:
                                for k in ("steam_appid", "steam", "cover", "hero", "cover_ts", "hero_ts", "steam_synced_at",
                                          "cover_custom", "hero_custom", "cover_source", "source", "size_gb"):
                                    if k in res_g:
                                        tgt[k] = res_g[k]
                                save_data(fresh)
                            synced += 1
                        else:
                            failed.append(src_g.get("name", "?"))
                        job_update(jid, done=done, synced=synced, failed=failed, current=src_g.get("name", ""))
            except Exception:
                log("sync_all error: " + traceback.format_exc())
            job_update(jid, status="done", done=done, synced=synced, failed=failed, current="")

        threading.Thread(target=worker, daemon=True).start()
        self._ok(job_id=jid, total=len(targets))

    def _api_steam_search(self, body):
        query = str(body.get("query") or "").strip()
        if not query:
            return self._err("请输入游戏名或 AppID")
        results = steam_search(query)
        self._ok(results=results)

    def _api_metadata_search(self, body):
        query = str(body.get("query") or "").strip()
        if not query:
            return self._err("请输入游戏名")
        data = load_data()
        try:
            results, errors = metadata_search(query, data)
        except Exception as ex:
            log("metadata_search error: " + traceback.format_exc())
            return self._err("搜索失败：" + str(ex))
        self._ok(results=results, errors=errors, configured=metadata_public(data))

    def _api_cover_apply_external(self, body):
        gid = body.get("game_id")
        cand = body.get("candidate") if isinstance(body.get("candidate"), dict) else {}
        data = load_data()
        game = next((g for g in data.get("games", []) if g.get("id") == gid), None)
        if not game:
            return self._err("游戏不存在")
        ok, err = apply_external_candidate(game, cand)
        if not ok:
            return self._err(err or "应用封面失败")
        save_data(data)
        label = "SteamGridDB" if str(cand.get("source") or "").lower() == "steamgriddb" else "IGDB"
        self._ok(message=f"已应用 {label} 的封面" + ("和资料" if str(cand.get("source") or "").lower() == "igdb" else ""),
                 steam=game.get("steam"), cover=game.get("cover"))

    def _api_metadata_settings_save(self, body):
        data = load_data()
        settings = data.get("settings") if isinstance(data.get("settings"), dict) else {}
        old = get_metadata_settings(data)
        if body.get("clear_sgdb"):
            settings["steamgriddb_api_key"] = ""
        elif "steamgriddb_api_key" in body:
            val = str(body.get("steamgriddb_api_key") or "").strip()
            if val:
                settings["steamgriddb_api_key"] = val
            elif old["steamgriddb_api_key"] and body.get("keep_existing", True):
                pass
        if body.get("clear_igdb"):
            settings["igdb_client_id"] = ""
            settings["igdb_client_secret"] = ""
        else:
            if "igdb_client_id" in body:
                val = str(body.get("igdb_client_id") or "").strip()
                if val:
                    settings["igdb_client_id"] = val
            if "igdb_client_secret" in body:
                val = str(body.get("igdb_client_secret") or "").strip()
                if val:
                    settings["igdb_client_secret"] = val
        data["settings"] = settings
        save_data(data)
        with _STEAM_LOCK:
            _IGDB_TOKEN.update({"key": "", "token": "", "exp": 0.0})
        self._ok(message="封面来源设置已保存", metadata_sources=metadata_public(data))

    def _api_steam_apply(self, body):
        gid = body.get("game_id")
        try:
            appid = int(body.get("appid"))
        except Exception:
            return self._err("AppID 无效")
        data = load_data()
        game = next((g for g in data.get("games", []) if g["id"] == gid), None)
        if not game:
            return self._err("游戏不存在")
        game["steam_appid"] = appid
        game["cover_custom"] = ""
        game["hero_custom"] = False
        try:
            for f in COVER_DIR.glob(f"{gid}_custom.*"):
                f.unlink(missing_ok=True)
        except Exception:
            pass
        ok, msg = sync_game_steam(game, force=True, rename=False)
        if not ok:
            return self._err(msg or "应用失败")
        save_data(data)
        self._ok(message="已应用 Steam 封面与信息", steam=game.get("steam"), cover=game.get("cover"))

    def _api_steam_clear(self, body):
        gid = body.get("game_id")
        data = load_data()
        game = next((g for g in data.get("games", []) if g["id"] == gid), None)
        if not game:
            return self._err("游戏不存在")
        custom = game.get("cover_custom") or ""
        has_custom = bool(custom) and (BASE / custom).is_file()
        if has_custom:
            game["cover"] = custom
            game["hero"] = custom if game.get("hero_custom") else game.get("hero", "")
            game["cover_ts"] = int(time.time())
            src = str(game.get("cover_source") or "custom").lower()
            game["cover_source"] = src if src in ("steamgriddb", "igdb") else "custom"
        else:
            game["cover"] = ""
            game["hero"] = ""
            game["cover_custom"] = ""
            game["hero_custom"] = False
            game["cover_ts"] = 0
            game["hero_ts"] = 0
            game["cover_source"] = ""
        game["steam"] = None
        game["steam_appid"] = None
        save_data(data)
        for fn in (f"{gid}.jpg", f"{gid}_hero.jpg"):
            try:
                (COVER_DIR / fn).unlink(missing_ok=True)
            except Exception:
                pass
        self._ok(message="已恢复默认封面")

    def _api_cover_set(self, body):
        gid = body.get("game_id")
        data_url = str(body.get("data_url") or "")
        m = re.match(r"^data:(image/(?:jpeg|jpg|png|webp));base64,(.+)$", data_url, re.S)
        if not m:
            return self._err("图片格式不支持，请选择 JPG / PNG / WebP 图片")
        mime = m.group(1).lower()
        ext = {"image/jpeg": "jpg", "image/jpg": "jpg", "image/png": "png", "image/webp": "webp"}[mime]
        try:
            raw = base64.b64decode(m.group(2), validate=False)
        except Exception:
            return self._err("图片数据损坏，请重新选择")
        if not raw:
            return self._err("图片是空的")
        if len(raw) > 8 * 1024 * 1024:
            return self._err("图片太大了，请换一张小于 8MB 的图片")
        magic_ok = (
            (ext == "jpg" and raw[:3] == b"\xff\xd8\xff")
            or (ext == "png" and raw[:8] == b"\x89PNG\r\n\x1a\n")
            or (ext == "webp" and raw[:4] == b"RIFF" and raw[8:12] == b"WEBP")
        )
        if not magic_ok:
            return self._err("这个文件不是有效的图片")
        data = load_data()
        game = next((g for g in data.get("games", []) if g["id"] == gid), None)
        if not game:
            return self._err("游戏不存在")
        COVER_DIR.mkdir(parents=True, exist_ok=True)
        try:
            for f in COVER_DIR.glob(f"{gid}_custom.*"):
                f.unlink(missing_ok=True)
        except Exception:
            pass
        dest_name = f"{gid}_custom.{ext}"
        try:
            (COVER_DIR / dest_name).write_bytes(raw)
        except Exception:
            return self._err("保存图片失败：" + traceback.format_exc().splitlines()[-1])
        now_ts = int(time.time())
        game["cover_custom"] = f"covers/{dest_name}"
        game["cover"] = game["cover_custom"]
        game["cover_ts"] = now_ts
        # 卡片和详情页大图都换成这张自定义封面（恢复默认时再回到 Steam 大图）
        game["hero"] = game["cover_custom"]
        game["hero_ts"] = now_ts
        game["hero_custom"] = True
        game["cover_source"] = "custom"
        save_data(data)
        self._ok(cover=game["cover"], cover_ts=now_ts, message="封面已更新")

    def _api_cover_reset(self, body):
        gid = body.get("game_id")
        data = load_data()
        game = next((g for g in data.get("games", []) if g["id"] == gid), None)
        if not game:
            return self._err("游戏不存在")
        try:
            for f in COVER_DIR.glob(f"{gid}_custom.*"):
                f.unlink(missing_ok=True)
        except Exception:
            pass
        now_ts = int(time.time())
        steam_cover = COVER_DIR / f"{gid}.jpg"
        steam_hero = COVER_DIR / f"{gid}_hero.jpg"
        game["cover_custom"] = ""
        if steam_cover.is_file():
            game["cover"] = f"covers/{gid}.jpg"
            game["cover_ts"] = now_ts
        else:
            game["cover"] = ""
            game["cover_ts"] = 0
        if game.get("hero_custom") or not game.get("hero") or not (BASE / (game.get("hero") or "")).is_file():
            if steam_hero.is_file():
                game["hero"] = f"covers/{gid}_hero.jpg"
                game["hero_ts"] = now_ts
            elif steam_cover.is_file():
                game["hero"] = f"covers/{gid}.jpg"
                game["hero_ts"] = now_ts
            else:
                game["hero"] = ""
                game["hero_ts"] = 0
            game["hero_custom"] = False
        game["cover_source"] = "steam" if steam_cover.is_file() else ""
        save_data(data)
        self._ok(cover=game.get("cover"), message="已恢复默认封面")

    def _api_migrate_start(self, body):
        gid = body.get("game_id")
        target_drive = str(body.get("drive") or "").strip().upper()
        subdir = str(body.get("subdir") or "").strip()
        data = load_data()
        game = next((g for g in data.get("games", []) if g["id"] == gid), None)
        if not game:
            return self._err("游戏不存在")
        with _MIGRATE_LOCK:
            if _MIGRATE_STATE.get("status") == "running":
                return self._err("已经有一个迁移任务在进行中，请等它完成；其他游戏可以照常玩")
            if _MIGRATE_STATE.get("status") in ("interrupted", "error") and MIGRATE_FILE.exists():
                return self._err("上次迁移还没有处理完，请先继续迁移或清理残留文件")
            if _MIGRATE_STATE.get("status") == "done":
                _MIGRATE_STATE.clear()
        exe = game.get("exe") or ""
        if not exe or not os.path.isfile(exe):
            return self._err("找不到游戏文件，可能已经被移动或删除了")
        procs = process_names()
        if game_running(game, procs):
            return self._err("游戏正在运行，请先退出游戏再迁移")
        src_root = os.path.normpath(compute_game_root(os.path.dirname(exe)))
        if not os.path.isdir(src_root):
            return self._err("找不到游戏所在的文件夹")
        if _is_forbidden_move_root(src_root):
            return self._err("这款游戏位于系统目录或 Program Files 里，自动迁移可能会失败，建议手动移动后重新添加")
        norm = target_drive.rstrip("\\")
        if len(norm) == 1:
            norm += ":"
        fixed = fixed_drives()
        if not any(d.rstrip("\\").upper() == norm.upper() for d in fixed):
            return self._err("目标磁盘不可用，请选择本机硬盘")
        drive_root = norm + "\\"
        parts = sanitize_subdir(subdir)
        if parts is None:
            return self._err("目标文件夹名字不合法（不能有 < > : \" | ? *，最多 4 层）")
        dest_root = os.path.normpath(os.path.join(drive_root, *parts, os.path.basename(src_root)))
        if os.path.normcase(dest_root) == os.path.normcase(src_root):
            return self._err("目标位置和现在的位置一样")
        if os.path.normcase(dest_root).startswith(os.path.normcase(src_root) + os.sep):
            return self._err("不能移动到游戏自己的文件夹里面")
        if os.path.exists(dest_root):
            return self._err("目标位置已有同名文件夹：" + dest_root)
        staging_root = dest_root + ".hub-migrating"
        if os.path.exists(staging_root):
            return self._err("发现上次残留的临时移动文件夹，请先删除它：" + staging_root)
        same_drive = os.path.normcase(os.path.splitdrive(src_root)[0]) == os.path.normcase(os.path.splitdrive(dest_root)[0])
        total = int(float(game.get("size_gb") or 0) * (1024 ** 3))
        if total <= 0:
            total = dir_size_bytes(src_root)
        if not same_drive:
            try:
                free = shutil.disk_usage(drive_root).free
            except Exception:
                free = 0
            if free and free < total + 200 * 1024 * 1024:
                return self._err(
                    "目标盘空间不够：需要约 %.1f GB，%s 盘只剩 %.1f GB（跨盘复制需要额外空间）"
                    % (total / (1024 ** 3), norm, free / (1024 ** 3))
                )
        bk = _prepare_migration_save_backup(game, "pre_migrate")
        if not bk.get("ok"):
            return self._err("迁移前备份存档失败，已停止迁移：" + bk.get("error", ""))
        res = _spawn_migration(game, src_root, dest_root, bk.get("id") or "", "")
        res["save_backup_note"] = bk.get("note") or ""
        res["save_backup"] = bk.get("backup")
        self._ok(**res)

    def _api_migrate_rollback(self, body):
        gid = body.get("game_id")
        hid = str(body.get("history_id") or "").strip()
        data = load_data()
        game = next((g for g in data.get("games", []) if g["id"] == gid), None)
        if not game:
            return self._err("游戏不存在")
        with _MIGRATE_LOCK:
            if _MIGRATE_STATE.get("status") == "running":
                return self._err("已经有一个迁移任务在进行中，请等它完成")
            if _MIGRATE_STATE.get("status") in ("interrupted", "error") and MIGRATE_FILE.exists():
                return self._err("上次迁移还没有处理完，请先继续或清理残留")
            if _MIGRATE_STATE.get("status") == "done":
                _MIGRATE_STATE.clear()
        hist = next((h for h in _load_migration_history() if h.get("id") == hid and h.get("game_id") == gid), None)
        if not hist or hist.get("status") != "done":
            return self._err("找不到可以撤销的迁移记录")
        exe = game.get("exe") or ""
        if _norm_key_path(exe) != _norm_key_path(hist.get("new_exe") or ""):
            return self._err("游戏位置已经变化，不能撤销这次迁移")
        if game_running(game, process_names()):
            return self._err("游戏正在运行，请先退出游戏再撤销迁移")
        src_root = os.path.normpath(compute_game_root(os.path.dirname(exe)))
        if not os.path.isdir(src_root):
            return self._err("找不到当前游戏文件夹，无法撤销迁移")
        old_root = os.path.normpath(str(hist.get("old_root") or ""))
        if not old_root or os.path.splitdrive(old_root)[1].strip("\\/") == "":
            return self._err("原迁移记录里的旧位置无效")
        if os.path.exists(old_root):
            return self._err("原来的位置已经有同名文件夹，无法自动撤销：" + old_root)
        staging_root = old_root + ".hub-migrating"
        if os.path.exists(staging_root):
            return self._err("发现上次残留的临时文件夹，请先删除：" + staging_root)
        old_drive_root = os.path.splitdrive(old_root)[0].upper() + "\\"
        fixed = fixed_drives()
        if not any(d.rstrip("\\").upper() == old_drive_root.rstrip("\\").upper() for d in fixed):
            return self._err("原来的磁盘现在不可用，无法撤销迁移")
        total = int(float(game.get("size_gb") or 0) * (1024 ** 3))
        if total <= 0:
            total = dir_size_bytes(src_root)
        same_drive = os.path.normcase(os.path.splitdrive(src_root)[0]) == os.path.normcase(os.path.splitdrive(old_root)[0])
        if not same_drive:
            try:
                free = shutil.disk_usage(old_drive_root).free
            except Exception:
                free = 0
            if free and free < total + 200 * 1024 * 1024:
                return self._err(
                    "原来的盘空间不够，无法搬回去：需要约 %.1f GB，%s 只剩 %.1f GB"
                    % (total / (1024 ** 3), old_drive_root.rstrip("\\"), free / (1024 ** 3))
                )
        bk = _prepare_migration_save_backup(game, "pre_rollback")
        if not bk.get("ok"):
            return self._err("撤销前备份存档失败，已停止撤销：" + bk.get("error", ""))
        res = _spawn_migration(game, src_root, old_root, bk.get("id") or "", rollback_of=hid)
        res["save_backup_note"] = bk.get("note") or ""
        self._ok(**res)

    def _api_migrate_cancel(self, body):
        with _MIGRATE_LOCK:
            if _MIGRATE_STATE.get("status") != "running":
                return self._err("现在没有正在进行的迁移")
            ev = _MIGRATE_RUNTIME.get("cancel")
        if not ev:
            return self._err("迁移正在收尾或已经完成，无法暂停")
        ev.set()
        self._ok(message="已暂停，正在保留进度…")

    def _api_migrate_resume(self, body):
        with _MIGRATE_LOCK:
            st = copy.deepcopy(_MIGRATE_STATE)
            if st.get("status") == "running":
                return self._err("迁移正在进行中")
            if not st or st.get("status") not in ("interrupted", "error"):
                return self._err("没有可以继续的迁移")
            th = _MIGRATE_RUNTIME.get("thread")
            if th and th.is_alive():
                return self._err("迁移线程还在收尾，请稍后再试")
            src = st.get("src_root") or ""
            staging = st.get("staging_root") or ""
            dest = st.get("dest_root") or ""
            if not (os.path.isdir(src) or os.path.isdir(staging) or os.path.isdir(dest)):
                return self._err("找不到原文件或已复制文件，只能清理这条迁移记录")
            jid = job_create("migrate")
            now = time.time()
            st.update({
                "job_id": jid,
                "status": "running",
                "stage": "preparing",
                "error": "",
                "phase": "正在继续迁移…",
                "speed_bps": 0,
                "eta_sec": None,
                "updated_at": now,
            })
            _MIGRATE_STATE.clear()
            _MIGRATE_STATE.update(st)
            _MIGRATE_RATE.update({"t": now, "moved": int(st.get("moved") or 0), "speed": 0.0})
            _MIGRATE_LAST_PERSIST[0] = 0.0
            try:
                _write_migrate_file(st)
            except Exception:
                log("persist migrate state error: " + traceback.format_exc())
            ev = threading.Event()
            th = threading.Thread(target=run_migrate_job, args=(jid, True), daemon=True, name="gamehub-migrate")
            _MIGRATE_RUNTIME.update({"thread": th, "cancel": ev, "job_id": jid})
        job_update(jid, status="running", phase="正在继续迁移…", progress=int(st.get("progress") or 0),
                   moved=int(st.get("moved") or 0), total=int(st.get("total") or 0),
                   src_root=src, dest_root=dest, game_id=st.get("game_id"), game_name=st.get("game_name") or "",
                   mode=st.get("mode") or "copy", speed_bps=0, eta_sec=None)
        th.start()
        self._ok(job_id=jid, resumed=True)

    def _api_migrate_discard(self, body):
        with _MIGRATE_LOCK:
            if _MIGRATE_STATE.get("status") == "running":
                return self._err("迁移正在进行中，先暂停再清理")
            st = copy.deepcopy(_MIGRATE_STATE)
        staging = st.get("staging_root") or ""
        if staging and os.path.basename(staging).endswith(".hub-migrating") and os.path.isdir(staging):
            try:
                shutil.rmtree(staging)
            except Exception as e:
                return self._err("清理残留失败：" + str(e))
        with _MIGRATE_LOCK:
            _MIGRATE_STATE.clear()
            _MIGRATE_RUNTIME.update({"thread": None, "cancel": None, "job_id": None})
        _clear_migrate_file()
        self._ok(message="已清理迁移残留，原游戏文件没有改动")

    def _api_migrate_dismiss(self, body):
        with _MIGRATE_LOCK:
            if _MIGRATE_STATE.get("status") == "running":
                return self._err("迁移正在进行中，不能忽略")
            _MIGRATE_STATE.clear()
            _MIGRATE_RUNTIME.update({"thread": None, "cancel": None, "job_id": None})
        _clear_migrate_file()
        self._ok(message="已忽略这个迁移记录")


# ----------------------------------------------------------------------------
# 启动
# ----------------------------------------------------------------------------
class Server(ThreadingHTTPServer):
    daemon_threads = True
    allow_reuse_address = True


def already_running(port):
    try:
        with urllib.request.urlopen(f"http://127.0.0.1:{port}/api/ping", timeout=1.2) as r:
            return b"gamehub" in r.read()
    except Exception:
        return False


def main():
    if not DATA_FILE.exists():
        try:
            save_data({"games": [], "trainers": []})
        except Exception:
            print("无法创建 games.json，请检查目录写入权限")
            sys.exit(1)

    port = int(os.environ.get("GAMEHUB_PORT", DEFAULT_PORT))
    if "--open" in sys.argv and already_running(port):
        webbrowser.open(f"http://127.0.0.1:{port}/")
        return

    recover_migrate_state()

    try:
        server = Server(("127.0.0.1", port), Handler)
    except OSError:
        # 端口被别的程序占用，往后找一个空闲端口
        for alt in range(port + 1, port + 30):
            try:
                server = Server(("127.0.0.1", alt), Handler)
                port = alt
                break
            except OSError:
                continue
        else:
            print("没有可用端口")
            sys.exit(1)

    threading.Thread(target=playtime_loop, daemon=True).start()

    url = f"http://127.0.0.1:{port}/"
    log(f"server started at {url}")
    if "--open" in sys.argv:
        threading.Timer(0.5, lambda: webbrowser.open(url)).start()
    try:
        st = load_data().get("settings") or {}
        if st.get("tray_enabled") and _tray_supported():
            threading.Timer(0.8, lambda: start_tray(url)).start()
    except Exception:
        log("auto tray start error: " + traceback.format_exc())
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        try:
            stop_tray()
        except Exception:
            pass


if __name__ == "__main__":
    main()