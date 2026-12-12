"""
╔══════════════════════════════════════════════════════════════╗
║   GHIDRA BRIDGE — detect · install · export for Ghidra       ║
╚══════════════════════════════════════════════════════════════╝

SENTINEL-F says what a file is and how dangerous it looks. Ghidra shows
what the code does. This module links the two:

  detect()          find a local Ghidra and a JDK 25+
  install()         download the official archives, check the SHA-256,
                    unpack them under <user data>/tools and add the
                    import script to Ghidra's script folder
  export_bundle()   write the file, the verdict and a manifest to a
                    folder Ghidra can open

Ghidra is a separate program (Apache-2.0, NSA). It runs outside the
SENTINEL-F sandbox: it parses the file in the normal Java process, with
network access. Nothing here runs automatically. The user must press the
button, and the panel says what that means.

Ghidra 12.2 needs a 64-bit JDK 25. The bundled JDK is portable: it lives
in the user data folder and is passed to Ghidra through JAVA_HOME only.
No PATH entry, no registry change, no admin rights.
"""
from __future__ import annotations

import datetime
import glob
import hashlib
import json
import os
import platform
import re
import shutil
import stat
import subprocess
import tarfile
import urllib.request
import zipfile
from pathlib import Path

from config.settings import APP_VERSION, DATA_DIR, USER_DIR

# ── Official sources ──────────────────────────────────────────────────────────
GHIDRA_VERSION = "12.2"
GHIDRA_TAG = "Ghidra_12.2_build"
GHIDRA_ZIP_NAME = "ghidra_12.2_PUBLIC_20261016.zip"
GHIDRA_ZIP_BYTES = 569_712_708
GHIDRA_ZIP_SHA256 = "2c2cd776db3c1f6a097ba418922378ac3649cadd5e844a6f5f088ae628a7be67"
GHIDRA_ZIP_URL = (
    "https://github.com/NationalSecurityAgency/ghidra/releases/download/"
    f"{GHIDRA_TAG}/{GHIDRA_ZIP_NAME}"
)
GHIDRA_PAGE = "https://github.com/NationalSecurityAgency/ghidra/releases/latest"
GHIDRA_TAG_PAGE = f"https://github.com/NationalSecurityAgency/ghidra/releases/tag/{GHIDRA_TAG}"
GHIDRA_DOCS = (
    f"https://github.com/NationalSecurityAgency/ghidra/blob/{GHIDRA_TAG}/GhidraDocs/GettingStarted.md"
)
GHIDRA_LICENCE = "https://github.com/NationalSecurityAgency/ghidra/blob/master/LICENSE"

JDK_MAJOR = 25
JDK_API = (
    "https://api.adoptium.net/v3/assets/latest/25/hotspot"
    "?architecture=x64&image_type=jdk&os={os}&vendor=eclipse"
)
JDK_PAGE = "https://adoptium.net/temurin/releases/?version=25"

# ── Limits ────────────────────────────────────────────────────────────────────
MAX_DOWNLOAD_BYTES = 2 << 30          # 2 GiB per archive
MAX_UNPACKED_BYTES = 8 << 30          # 8 GiB per archive after unpacking
# Download plus unpacked files peak at about 2.7 GB. Ask for 4 GB, so the
# disk does not fill up while both archives and both trees exist.
INSTALL_NEEDED_BYTES = 4 << 30
MAX_MANIFEST_BYTES = 512 << 10        # keep the export small and readable
MARKER_NAME = "ghidra.json"
SCRIPT_NAME = "sentinel_import.py"
MANIFEST_NAME = "sentinel-ghidra.json"
BUNDLE_PREFIX = "SENTINEL_GHIDRA"


class GhidraError(RuntimeError):
    """A failed detection, download or export. The text goes to the UI."""


def tool_root() -> Path:
    return USER_DIR / "tools"


def marker_path() -> Path:
    return DATA_DIR / MARKER_NAME


def gb(value) -> str:
    return f"{float(value or 0) / (1 << 30):.1f} GB"


def _existing_parent(path) -> Path:
    p = Path(path)
    while not p.exists() and p.parent != p:
        p = p.parent
    return p


def disk_space(path=None, required=INSTALL_NEEDED_BYTES) -> dict:
    """Free space where the tools go. The target folder may not exist yet."""
    anchor = _existing_parent(path or tool_root())
    try:
        usage = shutil.disk_usage(str(anchor))
    except OSError as exc:
        raise GhidraError(f"The free disk space cannot be read for {anchor} ({exc}).") from None
    return {"path": str(anchor), "free": usage.free, "total": usage.total,
            "required": required, "ok": usage.free >= required}


def require_disk_space(path=None, required=INSTALL_NEEDED_BYTES) -> dict:
    info = disk_space(path, required)
    if not info["ok"]:
        raise GhidraError(
            f"Not enough free disk space on {info['path']}: {gb(info['free'])} free, "
            f"about {gb(required)} needed. The download and the unpacked files need "
            "that space at the same time. Free some space and try again. Nothing "
            "was downloaded.")
    return info


# ══════════════════════════════════════════════════════════════════════════════
# Detection
# ══════════════════════════════════════════════════════════════════════════════
def _version_key(text) -> tuple:
    return tuple(int(n) for n in re.findall(r"\d+", str(text or ""))[:4])


def ghidra_version(home) -> str:
    """Version from Ghidra/application.properties, or an empty string."""
    props = Path(home) / "Ghidra" / "application.properties"
    try:
        for line in props.read_text(encoding="utf-8", errors="replace").splitlines():
            if line.startswith("application.version="):
                return line.split("=", 1)[1].strip()
    except OSError:
        pass
    return ""


def looks_like_ghidra(path) -> bool:
    p = Path(path)
    run = p / ("ghidraRun.bat" if os.name == "nt" else "ghidraRun")
    return (p / "support").is_dir() and run.exists() and (p / "Ghidra").is_dir()


def _remembered_home():
    try:
        data = json.loads(marker_path().read_text(encoding="utf-8"))
    except (OSError, ValueError):
        return None
    home = str((data or {}).get("ghidra_home") or "")
    return Path(home) if home else None


def _system_candidates():
    """Folders where people usually unpack Ghidra."""
    out = []
    if os.name == "nt":
        roots = [os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)"),
                 os.environ.get("LOCALAPPDATA"), os.environ.get("USERPROFILE"), "C:\\"]
    else:
        roots = [str(Path.home()), "/opt", "/usr/local"]
    for root in roots:
        if not root:
            continue
        try:
            out += [Path(p) for p in glob.glob(os.path.join(root, "ghidra*"))]
        except OSError:
            continue
    return out


def _path_candidate():
    """A ghidraRun or analyzeHeadless on PATH belongs to an install."""
    for name in ("ghidraRun", "analyzeHeadless", "ghidraRun.bat", "analyzeHeadless.bat"):
        exe = shutil.which(name)
        if not exe:
            continue
        p = Path(exe).resolve()
        for parent in (p.parent, p.parent.parent):
            if looks_like_ghidra(parent):
                return parent
    return None


def find_ghidra(extra=()) -> Path | None:
    """Return the newest usable Ghidra folder, or None."""
    seen = set()

    def check(path):
        if not path:
            return None
        try:
            p = Path(path).expanduser().resolve()
        except OSError:
            return None
        if str(p) in seen or not looks_like_ghidra(p):
            return None
        seen.add(str(p))
        return p

    for var in ("GHIDRA_HOME", "GHIDRA_INSTALL_DIR"):
        found = check(os.environ.get(var))
        if found:
            return found
    found = check(_remembered_home())
    if found:
        return found

    candidates = list(extra)
    try:
        candidates += sorted(tool_root().glob("ghidra*"))
    except OSError:
        pass
    candidates += _system_candidates()
    path_hit = _path_candidate()
    if path_hit:
        candidates.append(path_hit)

    valid = [p for p in (check(c) for c in candidates) if p]
    if not valid:
        return None
    valid.sort(key=lambda p: (_version_key(ghidra_version(p)), str(p)), reverse=True)
    return valid[0]


def java_major(text) -> int:
    """Major version from `java -version` output, or 0."""
    text = str(text or "")
    match = re.search(r'version\s+"(\d+)(?:\.(\d+))?', text) or re.search(r"openjdk\s+(\d+)", text, re.I)
    if not match:
        return 0
    major = int(match.group(1))
    # Old versions print 1.8.0_xxx.
    if major == 1 and match.lastindex and match.lastindex >= 2 and match.group(2):
        major = int(match.group(2))
    return major


def _run_java(exe) -> tuple[bool, str]:
    kwargs = {}
    if os.name == "nt":
        kwargs["creationflags"] = 0x08000000     # CREATE_NO_WINDOW
    try:
        res = subprocess.run([str(exe), "-version"], capture_output=True, text=True,
                             timeout=20, **kwargs)
    except (OSError, subprocess.SubprocessError):
        return False, ""
    text = (res.stderr or "") + (res.stdout or "")
    return res.returncode == 0, text


def _java_candidates():
    out = []
    env_home = os.environ.get("JAVA_HOME")
    if env_home:
        out.append(Path(env_home))
    try:
        out += sorted(tool_root().glob("jdk*"))
    except OSError:
        pass
    if os.name == "nt":
        roots = [os.environ.get("ProgramFiles"), os.environ.get("ProgramFiles(x86)"),
                 os.environ.get("LOCALAPPDATA")]
        extra = []
        for root in roots:
            if not root:
                continue
            for pattern in ("Java\\jdk-*", "Eclipse Adoptium\\jdk-*", "Microsoft\\jdk-*",
                            "Amazon Corretto\\jdk*", "Zulu\\zulu-*"):
                extra += glob.glob(os.path.join(root, pattern))
        out += [Path(p) for p in extra]
    else:
        out += [Path(p) for p in glob.glob("/usr/lib/jvm/*")]
    return out


def is_jdk(exe) -> bool:
    """A JDK has javac next to java. Ghidra refuses a JRE."""
    exe = Path(exe)
    javac = exe.parent / ("javac.exe" if os.name == "nt" else "javac")
    try:
        return javac.is_file()
    except OSError:
        return False


def find_java(extra=()) -> dict | None:
    """Best local Java, by JDK flag then version. Returns {exe, home, major, jdk, text}."""
    best = None
    seen = set()
    java_name = "java.exe" if os.name == "nt" else "java"

    def consider(path):
        exe = Path(path)
        if not exe.is_file():
            return
        try:
            key = str(exe.resolve())
        except OSError:
            return
        if key in seen:
            return
        seen.add(key)
        ok, text = _run_java(exe)
        if not ok:
            return
        major = java_major(text)
        if major <= 0:
            return
        nonlocal best
        jdk = is_jdk(exe)
        rank = (1 if jdk else 0, major)
        if best is None or rank > best["rank"]:
            best = {"exe": key, "home": str(exe.parent.parent if exe.parent.name == "bin"
                                           else exe.parent),
                    "major": major, "jdk": jdk, "rank": rank, "text": text.strip()}

    def consider_home(home):
        consider(Path(home) / "bin" / java_name)
        # A JDK archive unpacks into its own folder: tools/jdk/jdk-25.0.5+2/.
        try:
            for nested in sorted(Path(home).glob("jdk*")):
                consider(nested / "bin" / java_name)
        except OSError:
            pass

    for home in list(extra) + _java_candidates():
        consider_home(home)
    which = shutil.which("java")
    if which:
        consider(which)
    return best


def detect(ghidra_home=None, java_exe=None) -> dict:
    """Full status, with plain text for the panel."""
    home = Path(ghidra_home).expanduser() if ghidra_home else find_ghidra()
    if home is not None and not looks_like_ghidra(home):
        home = None
    java = None
    if java_exe:
        exe = Path(java_exe)
        ok, text = _run_java(exe)
        java = {"exe": str(exe), "home": str(exe.parent.parent),
                "major": java_major(text), "jdk": is_jdk(exe),
                "text": text.strip()}
        if not ok or java["major"] <= 0:
            java["broken"] = True
    else:
        java = find_java()

    version = ghidra_version(home) if home else ""
    java_ok = bool(java and java.get("jdk") and java.get("major", 0) >= JDK_MAJOR)
    if home and java_ok:
        state = "ready"
        detail = (f"Ghidra {version or '?'} and Java {java['major']} are ready. "
                  "Deep code analysis runs outside the sandbox.")
    elif home:
        state = "java"
        if java and not java.get("jdk"):
            detail = (f"Ghidra {version or '?'} is here, but Java {java['major']} has no "
                      "javac. Ghidra needs a JDK, not a JRE.")
        elif java:
            detail = (f"Ghidra {version or '?'} is here, but Java {java['major']} is too old. "
                      f"Ghidra {GHIDRA_VERSION} needs JDK {JDK_MAJOR} or newer.")
        else:
            detail = (f"Ghidra {version or '?'} is here, but no Java was found. "
                      f"Ghidra {GHIDRA_VERSION} needs JDK {JDK_MAJOR} or newer.")
    else:
        state = "missing"
        detail = ("Ghidra is not installed. Use the auto-setup, or get it from the "
                  "official release page.")

    return {
        "state": state,
        "detail": detail,
        "ghidra": {"home": str(home), "version": version,
                   "run": str(home / ("ghidraRun.bat" if os.name == "nt" else "ghidraRun"))
                   if home else ""} if home else None,
        "java": java,
        "jdk_major": JDK_MAJOR,
        "ghidra_version": GHIDRA_VERSION,
        "tools_dir": str(tool_root()),
        "links": {
            "ghidra": GHIDRA_PAGE,
            "ghidra_release": GHIDRA_TAG_PAGE,
            "ghidra_zip": GHIDRA_ZIP_URL,
            "jdk": JDK_PAGE,
            "docs": GHIDRA_DOCS,
            "licence": GHIDRA_LICENCE,
        },
    }


# ══════════════════════════════════════════════════════════════════════════════
# Download and unpack
# ══════════════════════════════════════════════════════════════════════════════
def _sha256(path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for block in iter(lambda: f.read(1 << 20), b""):
            h.update(block)
    return h.hexdigest()


def _download(url, dest, sha256=None, size=None, label="Download", progress=None,
              timeout=60, max_bytes=MAX_DOWNLOAD_BYTES) -> Path:
    """Stream a file to disk and check its size and SHA-256."""
    dest = Path(dest)
    dest.parent.mkdir(parents=True, exist_ok=True)
    req = urllib.request.Request(url, headers={"User-Agent": f"SENTINEL-F/{APP_VERSION}"})
    h = hashlib.sha256()
    done = 0
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            total = size or 0
            try:
                total = int(resp.headers.get("Content-Length") or total or 0)
            except (TypeError, ValueError):
                pass
            with open(dest, "wb") as f:
                while True:
                    chunk = resp.read(1 << 20)
                    if not chunk:
                        break
                    done += len(chunk)
                    if done > max_bytes:
                        raise GhidraError(f"{label}: the download is larger than the limit.")
                    h.update(chunk)
                    f.write(chunk)
                    if progress:
                        progress(label, done, total)
    except GhidraError:
        dest.unlink(missing_ok=True)
        raise
    except Exception as exc:
        dest.unlink(missing_ok=True)
        raise GhidraError(f"{label}: download failed ({exc}).") from None
    if size and done != int(size):
        dest.unlink(missing_ok=True)
        raise GhidraError(f"{label}: the download is {done} bytes, expected {size}.")
    if sha256 and h.hexdigest().lower() != str(sha256).lower():
        dest.unlink(missing_ok=True)
        raise GhidraError(
            f"{label}: the SHA-256 does not match the official value. "
            "The file was deleted. Try again, or download it in a browser.")
    return dest


def safe_extract(zip_path, dest, progress=None, label="Archive") -> Path:
    """Unpack a zip or tar.gz after checking every path, link and the total size."""
    if str(zip_path).lower().endswith((".tar.gz", ".tgz")):
        return _safe_extract_tar(zip_path, dest, progress=progress, label=label)
    dest = Path(dest).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    try:
        zf = zipfile.ZipFile(zip_path)
    except (OSError, zipfile.BadZipFile) as exc:
        raise GhidraError(f"{label}: the archive cannot be opened ({exc}).") from None
    with zf:
        infos = zf.infolist()
        total = sum(max(0, i.file_size) for i in infos)
        if total > MAX_UNPACKED_BYTES:
            raise GhidraError(f"{label}: the archive is too large after unpacking "
                              f"({total} bytes).")
        for info in infos:
            target = (dest / info.filename).resolve()
            if target != dest and dest not in target.parents:
                raise GhidraError(f"{label}: unsafe path in the archive: {info.filename}")
            mode = (info.external_attr >> 16) & 0xFFFF
            if stat.S_ISLNK(mode):
                raise GhidraError(f"{label}: the archive contains a link: {info.filename}")
        for i, info in enumerate(infos, 1):
            try:
                zf.extract(info, dest)
            except (OSError, zipfile.BadZipFile) as exc:
                raise GhidraError(f"{label}: unpack failed ({exc}).") from None
            mode = (info.external_attr >> 16) & 0xFFFF
            if mode and os.name != "nt" and not info.is_dir():
                target = dest / info.filename
                try:
                    os.chmod(target, mode & 0o777)
                except OSError:
                    pass
            if progress and i % 200 == 0:
                progress(f"{label}: unpacking", i, len(infos))
    return dest


def _safe_extract_tar(archive, dest, progress=None, label="Archive") -> Path:
    """The same checks for tar.gz. Links inside the archive become plain files."""
    dest = Path(dest).resolve()
    dest.mkdir(parents=True, exist_ok=True)
    try:
        tf = tarfile.open(archive, "r:gz")
    except (OSError, tarfile.TarError) as exc:
        raise GhidraError(f"{label}: the archive cannot be opened ({exc}).") from None
    with tf:
        members = tf.getmembers()
        total = sum(max(0, m.size) for m in members if m.isfile())
        if total > MAX_UNPACKED_BYTES:
            raise GhidraError(f"{label}: the archive is too large after unpacking "
                              f"({total} bytes).")
        allowed, links = [], []
        for info in members:
            target = (dest / info.name).resolve()
            if target != dest and dest not in target.parents:
                raise GhidraError(f"{label}: unsafe path in the archive: {info.name}")
            if info.issym() or info.islnk():
                # The JDK archive links licence files. Read the target and write
                # a plain copy, but only when the target stays in the folder.
                base = target.parent if info.issym() else dest
                raw = Path(info.linkname)
                source = (raw if raw.is_absolute() else base / raw).resolve()
                if source != dest and dest not in source.parents:
                    raise GhidraError(f"{label}: unsafe link in the archive: "
                                      f"{info.name} -> {info.linkname}")
                links.append((target, source))
                continue
            if not (info.isfile() or info.isdir()):
                continue
            allowed.append(info)
        for i, info in enumerate(allowed, 1):
            try:
                try:
                    tf.extract(info, dest, set_attrs=False, filter="data")
                except TypeError:          # Python without the tar filter argument
                    tf.extract(info, dest, set_attrs=False)
            except (OSError, tarfile.TarError) as exc:
                raise GhidraError(f"{label}: unpack failed ({exc}).") from None
            if info.mode and not info.isdir() and os.name != "nt":
                try:
                    os.chmod(dest / info.name, info.mode & 0o777)
                except OSError:
                    pass
            if progress and i % 200 == 0:
                progress(f"{label}: unpacking", i, len(allowed))
        copied = 0
        for target, source in links:
            try:
                if not source.is_file() or target.exists():
                    continue
                copied += source.stat().st_size
                if total + copied > MAX_UNPACKED_BYTES:
                    raise GhidraError(f"{label}: the archive is too large after unpacking.")
                target.parent.mkdir(parents=True, exist_ok=True)
                shutil.copyfile(source, target)
            except OSError as exc:
                raise GhidraError(f"{label}: unpack failed ({exc}).") from None
    return dest


def jdk_asset() -> dict:
    """Current Temurin JDK 25 zip plus its SHA-256, from the Adoptium API."""
    system = platform.system().lower()
    os_name = {"windows": "windows", "linux": "linux", "darwin": "mac"}.get(system, system)
    url = JDK_API.format(os=os_name)
    try:
        with urllib.request.urlopen(urllib.request.Request(
                url, headers={"User-Agent": f"SENTINEL-F/{APP_VERSION}"}), timeout=60) as resp:
            raw = resp.read(1 << 20)
        data = json.loads(raw.decode("utf-8"))
    except Exception as exc:
        raise GhidraError(
            f"Java {JDK_MAJOR}: the download list could not be read ({exc}). "
            f"Get it from {JDK_PAGE}") from None
    if not isinstance(data, list) or not data:
        raise GhidraError(f"Java {JDK_MAJOR}: no download found. Use {JDK_PAGE}")
    binary = (data[0] or {}).get("binary") or {}
    package = binary.get("package") or {}
    link = package.get("link") or ""
    if not link.startswith("https://"):
        raise GhidraError(f"Java {JDK_MAJOR}: the download link is not valid. Use {JDK_PAGE}")
    name = Path(str(package.get("name") or "jdk.zip")).name
    return {
        "link": link,
        "name": name,
        "checksum": str(package.get("checksum") or ""),
        "size": package.get("size") or 0,
        "release": (data[0] or {}).get("release_name") or f"JDK {JDK_MAJOR}",
    }


def _unpack_into(archive, root, label, progress=None) -> Path:
    """Unpack into a staging folder, then move the result into place.

    A broken archive leaves no half-written Ghidra folder behind.
    """
    import tempfile

    root = Path(root)
    root.mkdir(parents=True, exist_ok=True)
    staging = Path(tempfile.mkdtemp(prefix=".staging-", dir=str(root)))
    try:
        safe_extract(archive, staging, progress=progress, label=label)
        moved = []
        for child in sorted(staging.iterdir()):
            target = root / child.name
            backup = None
            if target.exists():
                backup = root / f".old-{child.name}"
                shutil.rmtree(backup, ignore_errors=True)
                shutil.move(str(target), str(backup))
            try:
                shutil.move(str(child), str(target))
            except Exception:
                if backup is not None:      # keep the working copy on a failed move
                    shutil.move(str(backup), str(target))
                raise
            if backup is not None:
                shutil.rmtree(backup, ignore_errors=True)
            moved.append(target)
        if not moved:
            raise GhidraError(f"{label}: the archive is empty.")
    finally:
        shutil.rmtree(staging, ignore_errors=True)
    return root


def install(progress=None, log=None, ghidra_zip=None) -> dict:
    """Download, verify and unpack Ghidra plus a portable JDK.

    Everything stays under <user data>/tools. No system change.
    ghidra_zip: a local archive (offline install or test). The SHA-256 is
    checked in every case. The disk space is checked before the download.
    """
    def say(msg):
        if log:
            log(msg)

    root = tool_root()
    space = require_disk_space(root)
    say(f"Free space on {space['path']}: {gb(space['free'])} "
        f"(setup needs about {gb(space['required'])}).")

    root.mkdir(parents=True, exist_ok=True)
    downloads = root / "_download"
    downloads.mkdir(parents=True, exist_ok=True)

    archive = Path(ghidra_zip) if ghidra_zip else downloads / GHIDRA_ZIP_NAME
    if ghidra_zip:
        say(f"Using the local Ghidra archive: {archive}")
    if not archive.exists():
        say(f"Downloading Ghidra {GHIDRA_VERSION} (about "
            f"{GHIDRA_ZIP_BYTES // (1024 * 1024)} MB) from the official release page.")
        _download(GHIDRA_ZIP_URL, archive, sha256=GHIDRA_ZIP_SHA256, size=GHIDRA_ZIP_BYTES,
                  label=f"Ghidra {GHIDRA_VERSION}", progress=progress)
    if _sha256(archive) != GHIDRA_ZIP_SHA256:
        if archive.parent == downloads:
            archive.unlink(missing_ok=True)
            raise GhidraError("The Ghidra download is incomplete or damaged. "
                              "It was deleted. Try again.")
        raise GhidraError("The Ghidra archive is not the official file: SHA-256 mismatch. "
                          f"Use {GHIDRA_TAG_PAGE}.")
    say("Ghidra archive checked: SHA-256 matches the release page.")
    _unpack_into(archive, root, f"Ghidra {GHIDRA_VERSION}", progress=progress)

    home = _installed_home(root)
    if home is None:
        raise GhidraError("Ghidra was unpacked, but the program folder was not found. "
                          f"Open {root} and check the folder.")
    say(f"Ghidra is ready: {home}")

    asset = jdk_asset()
    jdk_archive = downloads / asset["name"]
    if not jdk_archive.exists():
        say(f"Downloading {asset['release']} from Adoptium (about "
            f"{int(asset.get('size') or 0) // (1024 * 1024)} MB).")
        _download(asset["link"], jdk_archive, sha256=asset["checksum"], size=asset["size"],
                  label=asset["release"], progress=progress)
    if asset["checksum"] and _sha256(jdk_archive) != asset["checksum"]:
        if jdk_archive.parent == downloads:
            jdk_archive.unlink(missing_ok=True)
            raise GhidraError("The Java download is incomplete or damaged. "
                              "It was deleted. Try again.")
        raise GhidraError("The Java archive is not the official file: SHA-256 mismatch. "
                          f"Get it from {JDK_PAGE}")
    _unpack_into(jdk_archive, root / "jdk", asset["release"], progress=progress)
    java = find_java(extra=[root / "jdk"])
    if not java or not java.get("jdk") or java["major"] < JDK_MAJOR:
        raise GhidraError(f"Java was unpacked, but no JDK {JDK_MAJOR}+ was found under "
                          f"{root / 'jdk'}.")
    say(f"Java {java['major']} is ready: {java['exe']}")

    copied = install_script()
    say(f"Import script: {copied[0]}"
        if copied else f"Import script: could not write to {Path.home() / 'ghidra_scripts'}.")

    marker_path().parent.mkdir(parents=True, exist_ok=True)
    marker_path().write_text(json.dumps({
        "ghidra_home": str(home),
        "ghidra_version": ghidra_version(home) or GHIDRA_VERSION,
        "java_home": java["home"],
        "java_exe": java["exe"],
        "java_major": java["major"],
        "installed_at": datetime.datetime.now().isoformat(sep=" ", timespec="seconds"),
        "source": GHIDRA_TAG_PAGE,
        "sha256": GHIDRA_ZIP_SHA256,
    }, indent=2), encoding="utf-8")

    for path in (archive, jdk_archive):
        try:
            if path.exists() and path.parent == downloads:
                path.unlink()
        except OSError:
            pass
    say("Setup complete. SENTINEL-F changed nothing outside its data folder.")
    return detect(ghidra_home=home, java_exe=java["exe"])


def _installed_home(root) -> Path | None:
    """The newest Ghidra that was just unpacked, ignoring GHIDRA_HOME."""
    try:
        found = [p for p in Path(root).glob("ghidra*") if looks_like_ghidra(p)]
    except OSError:
        return None
    if not found:
        return None
    found.sort(key=lambda p: _version_key(ghidra_version(p)), reverse=True)
    return found[0]


def install_script() -> list:
    r"""Copy the import script into the user script folder Ghidra always reads.

    Ghidra searches $USER_HOME/ghidra_scripts by default, in the GUI and in
    analyzeHeadless. On Windows that is %USERPROFILE%\ghidra_scripts.
    """
    target = Path.home() / "ghidra_scripts" / SCRIPT_NAME
    try:
        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(GHIDRA_SCRIPT, encoding="utf-8")
    except OSError:
        return []
    return [str(target)]


def _launcher_command(run, windows=None) -> list:
    """cmd needs /s and doubled quotes when the path has spaces."""
    windows = (os.name == "nt") if windows is None else windows
    return ["cmd", "/s", "/c", f'""{run}""'] if windows else [str(run)]


def launch(home=None, java_home=None) -> subprocess.Popen:
    """Start the Ghidra GUI with the detected JDK, outside the sandbox."""
    home = Path(home) if home else find_ghidra()
    if home is None:
        raise GhidraError("Ghidra is not installed yet.")
    run = home / ("ghidraRun.bat" if os.name == "nt" else "ghidraRun")
    if not run.exists():
        raise GhidraError(f"No launcher in {home}. The folder is not a Ghidra install.")
    if java_home is None:
        java = find_java()
        java_home = java["home"] if java else None
    env = os.environ.copy()
    if java_home:
        env["JAVA_HOME"] = str(java_home)
    kwargs = {"cwd": str(home), "env": env, "close_fds": True}
    return subprocess.Popen(_launcher_command(run), **kwargs)


# ══════════════════════════════════════════════════════════════════════════════
# Export bundle
# ══════════════════════════════════════════════════════════════════════════════
def _trim_iocs(iocs, limit=40):
    out = {}
    for kind in sorted((iocs or {}).keys()):
        values = iocs.get(kind)
        if not isinstance(values, list):
            continue
        clean = [str(v) for v in values if isinstance(v, (str, int))][:limit]
        if clean:
            out[str(kind)] = clean
    return out


def _trim_imports(imports, dll_limit=40, api_limit=80):
    out = {}
    for dll, names in list((imports or {}).items())[:dll_limit]:
        if isinstance(names, list):
            out[str(dll)] = [str(n) for n in names[:api_limit]]
    return out


def build_manifest(result) -> dict:
    """Small, stable JSON with everything Ghidra needs from the analysis."""
    result = result or {}
    file_info = result.get("file") or {}
    hashes = result.get("hashes") or {}
    score = result.get("score") or {}
    threat = result.get("threat") or {}
    analyzers = ((result.get("report") or {}).get("analyzers") or {})
    pe = analyzers.get("pe") or {}
    iocs = ((analyzers.get("baseline") or {}).get("iocs") or {})
    findings = []
    for item in (score.get("findings") or [])[:60]:
        if not isinstance(item, dict):
            continue
        findings.append({
            "severity": item.get("severity"),
            "code": item.get("code"),
            "desc": item.get("desc"),
            "source": item.get("source"),
            "weight": item.get("weight"),
        })
    manifest = {
        "schema": "sentinel-f/ghidra-bundle/1",
        "tool": {"name": "SENTINEL-F", "version": APP_VERSION},
        "created": datetime.datetime.now().isoformat(sep=" ", timespec="seconds"),
        "file": {
            "name": file_info.get("name"),
            "size": file_info.get("size"),
            "source_path": file_info.get("path"),
            "sha256": hashes.get("sha256") or file_info.get("sha256"),
            "sha1": hashes.get("sha1"),
            "md5": hashes.get("md5"),
            "kind": result.get("kind"),
            "true_type": (result.get("filetype") or {}).get("description")
            if isinstance(result.get("filetype"), dict) else result.get("filetype"),
        },
        "verdict": {
            "level": score.get("level") or threat.get("verdict"),
            "score": score.get("score"),
            "headline": threat.get("headline"),
            "critical": threat.get("critical"),
            "warnings": threat.get("warnings"),
            "signals": score.get("total_signals", len(score.get("findings") or [])),
        },
        "findings": findings,
        "iocs": _trim_iocs(iocs),
        "pe": {
            "machine": pe.get("machine"),
            "type": pe.get("type"),
            "subsystem": pe.get("subsystem"),
            "entrypoint": pe.get("entrypoint"),
            "image_base": pe.get("image_base"),
            "dotnet": pe.get("dotnet"),
            "imphash": pe.get("imphash"),
            "compile_time": pe.get("compile_time"),
            "packers": pe.get("packers") or [],
            "entrypoint_section": pe.get("entrypoint_section"),
            "sections": (pe.get("sections") or [])[:40],
            "imports": _trim_imports(pe.get("imports")),
            "api_capabilities": {
                group: {"desc": (info or {}).get("desc"),
                        "apis": list((info or {}).get("apis") or [])[:30]}
                for group, info in list((pe.get("api_capabilities") or {}).items())[:20]
            },
        } if pe else None,
        "notice": ("Static indicators are evidence, not proof. SENTINEL-F analysed "
                   "a copy in its sandbox; Ghidra reads the file outside the sandbox."),
    }
    raw = json.dumps(manifest, ensure_ascii=True)
    if len(raw) > MAX_MANIFEST_BYTES:
        manifest["findings"] = manifest["findings"][:20]
        manifest["iocs"] = {k: v[:10] for k, v in manifest["iocs"].items()}
        if manifest.get("pe"):
            manifest["pe"]["imports"] = {}
            manifest["pe"]["sections"] = manifest["pe"]["sections"][:15]
    return manifest


def export_bundle(result, dest_dir, sample_path=None, note="") -> dict:
    """Write the file, a manifest, a Ghidra script and a short README.

    sample_path: the original file. It is copied into the bundle so Ghidra
    can open it. Without it, only the manifest is written.
    """
    dest_dir = Path(dest_dir)
    if not dest_dir.is_dir():
        raise GhidraError(f"The target folder does not exist: {dest_dir}")
    manifest = build_manifest(result)
    sha = (manifest["file"].get("sha256") or "unknown")[:8]
    name = f"{BUNDLE_PREFIX}_{sha or 'unknown'}"
    bundle = dest_dir / name
    counter = 2
    while bundle.exists():
        bundle = dest_dir / f"{name}_{counter}"
        counter += 1
    try:
        bundle.mkdir(parents=True)
        sample_copy = None
        if sample_path:
            source = Path(sample_path)
            if source.is_file():
                sample_dir = bundle / "sample"
                sample_dir.mkdir()
                sample_copy = sample_dir / source.name
                shutil.copy2(source, sample_copy)
                expected = manifest["file"].get("sha256")
                if expected and _sha256(sample_copy) != expected:
                    note = (note + " " if note else "") + (
                        "WARNING: the file changed since the analysis. The manifest "
                        "hash is from the analysis; the copy is the current file.")
            else:
                note = (note + " " if note else "") + "The original file was not found; only the report was copied."
        manifest["bundle"] = {
            "sample": f"sample/{sample_copy.name}" if sample_copy else None,
            "script": SCRIPT_NAME,
            "note": note or "",
        }
        (bundle / MANIFEST_NAME).write_text(json.dumps(manifest, indent=2, ensure_ascii=True),
                                            encoding="utf-8")
        (bundle / SCRIPT_NAME).write_text(GHIDRA_SCRIPT, encoding="utf-8")
        (bundle / "README.txt").write_text(_bundle_readme(manifest, bool(sample_copy)),
                                           encoding="utf-8")
    except OSError as exc:
        raise GhidraError(f"The bundle could not be written: {exc}") from None
    return {"dir": str(bundle), "manifest": str(bundle / MANIFEST_NAME),
            "script": str(bundle / SCRIPT_NAME),
            "sample": str(sample_copy) if sample_copy else ""}


def _bundle_readme(manifest, has_sample) -> str:
    v = manifest.get("verdict") or {}
    f = manifest.get("file") or {}
    lines = [
        "SENTINEL-F  >  GHIDRA  ·  evidence bundle",
        "",
        f"File:      {f.get('name') or '?'}",
        f"SHA-256:   {f.get('sha256') or '?'}",
        f"Verdict:   {v.get('level') or '?'} "
        f"({'?' if v.get('score') is None else v.get('score')}/100)",
        f"Headline:  {v.get('headline') or '-'}",
        "",
        "HOW TO USE",
    ]
    if has_sample:
        lines += [
            "1. Start Ghidra and open the file in sample/.",
            "2. Let the auto-analysis finish.",
            "3. Open Window > Script Manager.",
            "4. Run sentinel_import.py. It writes the verdict, the findings",
            "   and the indicators into the program at the entry point.",
            "",
            "The script also works from the command line:",
            "  analyzeHeadless <project> <name> -import <file> \\",
            "    -postScript sentinel_import.py",
            "",
            "If you installed Ghidra with SENTINEL-F, the script is already",
            "in your user script folder (ghidra_scripts).",
        ]
    else:
        lines += [
            "This bundle has no sample copy. Open the original file in Ghidra",
            "yourself, then run sentinel_import.py next to it (or import this",
            "JSON by hand).",
        ]
    note = (manifest.get("bundle") or {}).get("note")
    if note:
        lines += ["", "NOTE", note]
    lines += [
        "",
        "LIMITS",
        "Ghidra runs outside the SENTINEL-F sandbox. It parses the file in a",
        "normal Java process with network access. Open only files you are",
        "allowed to examine.",
        "",
        "Static indicators are evidence, not proof.",
        "",
        f"Made by SENTINEL-F {manifest.get('tool', {}).get('version', '')}",
    ]
    return "\n".join(lines) + "\n"


# ══════════════════════════════════════════════════════════════════════════════
# Ghidra script (Python 2.7 and 3 compatible)
# ══════════════════════════════════════════════════════════════════════════════
GHIDRA_SCRIPT = r'''# SENTINEL-F evidence import for Ghidra.
# Reads sentinel-ghidra.json and writes the verdict, the findings and the
# indicators into the current program. It changes no bytes.
# Works with Ghidra's Python (Jython 2.7) and with PyGhidra.
import io
import json
import os

MANIFEST = "sentinel-ghidra.json"


def _manifest_path():
    args = getScriptArgs()
    if args and len(args) > 0:
        first = args[0]
        if os.path.isdir(first):
            return os.path.join(first, MANIFEST)
        if os.path.basename(first) == MANIFEST and os.path.isfile(first):
            return first
    try:
        exe = currentProgram.getExecutablePath()
        if exe:
            exe = exe.replace("\\", "/")
            folder = os.path.dirname(exe)
            for candidate in (folder, os.path.dirname(folder)):
                path = os.path.join(candidate, MANIFEST)
                if os.path.isfile(path):
                    return path
    except Exception:
        pass
    return os.path.join(os.getcwd(), MANIFEST)


def _read(path):
    handle = io.open(path, "r", encoding="utf-8")
    try:
        return json.load(handle)
    finally:
        handle.close()


def _text(data):
    v = data.get("verdict") or {}
    f = data.get("file") or {}
    out = [
        "SENTINEL-F  %s  (%s/100)" % (v.get("level") or "?",
                                       "?" if v.get("score") is None else v.get("score")),
        v.get("headline") or "",
        "SHA-256: %s" % (f.get("sha256") or "?"),
        "",
        "FINDINGS",
    ]
    for item in (data.get("findings") or [])[:12]:
        out.append("- [%s] %s: %s" % (item.get("severity") or "?",
                                      item.get("code") or "?",
                                      item.get("desc") or ""))
    iocs = data.get("iocs") or {}
    if iocs:
        out.append("")
        out.append("INDICATORS")
        for kind in sorted(iocs.keys()):
            values = iocs.get(kind) or []
            if values:
                out.append("%s: %s" % (kind, ", ".join([str(x) for x in values[:8]])))
    out.append("")
    out.append("Static indicators are evidence, not proof. Source: SENTINEL-F")
    return "\n".join(out)


def main():
    path = _manifest_path()
    if not os.path.isfile(path):
        print("SENTINEL-F: no %s found next to the program." % MANIFEST)
        return
    data = _read(path)
    text = _text(data)[:4000]
    try:
        address = currentProgram.getEntryPoint()
        if address is None:
            address = currentProgram.getMinAddress()
        createPlateComment(address, text)
    except Exception as exc:
        print("SENTINEL-F: plate comment not written (%s)." % exc)
    try:
        address = currentProgram.getEntryPoint() or currentProgram.getMinAddress()
        createBookmark(address, "SENTINEL-F", text[:900])
    except Exception as exc:
        print("SENTINEL-F: bookmark not written (%s)." % exc)
    print("SENTINEL-F: verdict %s" % ((data.get("verdict") or {}).get("level") or "?"))


main()
'''
