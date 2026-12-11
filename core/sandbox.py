"""
Analyse-Sandbox für Windows – jede Datei wird in einem abgeschotteten Prozess untersucht.

Schutzschichten (alle mit Windows-Bordmitteln, keine Admin-Rechte nötig):
  1. Eigener Worker-Prozess      → Absturz/Exploit eines Parsers trifft nie die App
  2. Low Integrity Level          → Worker kann nichts in Benutzerdateien, Programme
                                    oder die Registry schreiben (wie die Browser-Sandbox)
  3. Job Object                   → max. 1 aktiver Prozess (kann NICHTS starten),
                                    RAM-Obergrenze, CPU-Zeitlimit, Kill beim Schließen,
                                    kein Zugriff auf Zwischenablage/Desktop/Systemeinstellungen
  4. Wanduhr-Timeout              → hängende Analysen werden beendet

Der Worker schreibt nur in einen eigenen Ordner unter %LOCALAPPDATA%Low.
Sprengt eine Datei die Sandbox (Speicher, Zeit, Absturz), ist das selbst ein Befund.
"""
import ctypes
import json
import os
import shutil
import stat
import subprocess
import sys
import threading
import time
import uuid
from ctypes import wintypes
from pathlib import Path

IS_WINDOWS = sys.platform == "win32"

# ─── Grenzwerte ──────────────────────────────────────────────────────────────
MEMORY_LIMIT = 2 << 30          # 2 GiB pro Worker
CPU_TIME_LIMIT = 240            # Sekunden reine CPU-Zeit
WALL_TIMEOUT = 300              # Sekunden Wanduhr
JOB_MAX_AGE = 24 * 3600         # alte Job-Ordner werden danach aufgeräumt

# Harte Grenzen für Beweismittel und Worker-Ausgaben. Sie verhindern, dass eine
# einzelne Datei den Job-Ordner oder den Arbeitsspeicher der App volllaufen lässt.
MAX_STAGE_BYTES = 8 << 30       # 8 GiB pro Beweismittel (Datei oder Ordner)
MAX_STAGE_ENTRIES = 200_000     # Dateien + Ordner pro Beweismittel
STAGE_RESERVE_BYTES = 1 << 30   # so viel freier Platz muss nach dem Kopieren bleiben
MAX_RESULT_BYTES = 64 << 20     # result.json / diff.json / mailbox.json
MAX_PREVIEW_BYTES = 16 << 20    # preview.png / diff.png
MAX_PREVIEW_TEXT_BYTES = 64 << 10
MAX_PROGRESS_BYTES = 4 << 20
FILE_ATTRIBUTE_REPARSE_POINT = 0x400

WORKER_FLAG = "--sentinel-worker"
SELFTEST_FLAG = "--sentinel-selftest"
DIFF_FLAG = "--sentinel-diff"
MAILBOX_FLAG = "--sentinel-mailbox"


def jobs_root():
    base = os.environ.get("LOCALAPPDATA")
    root = Path(base + "Low") if base else Path.home() / "AppData" / "LocalLow"
    return root / "DGKN_Sentinel" / "jobs"


def worker_command(*args):
    """Kommandozeile für den Worker – im Quellcode-Betrieb und als gebaute EXE."""
    if getattr(sys, "frozen", False):
        return [sys.executable, *args]
    main = Path(__file__).resolve().parent.parent / "main.py"
    # -B: keine .pyc schreiben (Low-IL darf dort ohnehin nicht schreiben), -X utf8: stabile Kodierung
    return [sys.executable, "-B", "-X", "utf8", str(main), *args]


# ─── Eingaben und Umgebung prüfen ────────────────────────────────────────────
class SandboxInputError(OSError):
    """Das Beweismittel lässt sich nicht sicher in die Sandbox übernehmen."""


def _is_link_or_reparse(st):
    """Symlink, Junction oder anderer Reparse Point (Windows)."""
    return stat.S_ISLNK(st.st_mode) or bool(
        getattr(st, "st_file_attributes", 0) & FILE_ATTRIBUTE_REPARSE_POINT)


def _lstat(path):
    try:
        return os.lstat(path)
    except OSError as exc:
        raise SandboxInputError(f"Beweismittel nicht lesbar: {exc}") from exc


def validate_input(path, allow_dir=False):
    """
    Prüft ein Beweismittel, bevor die App es öffnet oder in den Job-Ordner kopiert.
    Lehnt Links, Reparse Points, Spezialdateien, zu große Dateien und zu viele
    Einträge ab. → {'kind': 'file'|'dir', 'size': int, 'entries': int}
    """
    p = Path(path)
    st = _lstat(p)
    if _is_link_or_reparse(st):
        raise SandboxInputError("Links und Reparse Points werden nicht analysiert. "
                                "Bitte die echte Datei oder den echten Ordner wählen.")
    if stat.S_ISREG(st.st_mode):
        if st.st_size > MAX_STAGE_BYTES:
            raise SandboxInputError(
                f"Datei ist zu groß ({st.st_size:,} Bytes; Grenze {MAX_STAGE_BYTES:,}).")
        return {"kind": "file", "size": int(st.st_size), "entries": 1}
    if not (allow_dir and stat.S_ISDIR(st.st_mode)):
        raise SandboxInputError("Beweismittel ist keine normale Datei" +
                                (" oder kein normaler Ordner." if allow_dir else "."))
    if p.parent == p:
        raise SandboxInputError("Eine Laufwerkswurzel wird nicht als Beweismittel kopiert.")

    total = 0
    entries = 1
    stack = [p]
    while stack:
        current = stack.pop()
        try:
            with os.scandir(current) as it:
                for entry in it:
                    entries += 1
                    if entries > MAX_STAGE_ENTRIES:
                        raise SandboxInputError(f"Ordner enthält mehr als {MAX_STAGE_ENTRIES:,} Einträge.")
                    try:
                        est = entry.stat(follow_symlinks=False)
                    except OSError as exc:
                        raise SandboxInputError(f"Eintrag nicht lesbar: {entry.path}: {exc}") from exc
                    if _is_link_or_reparse(est):
                        raise SandboxInputError(f"Ordner enthält einen Link oder Reparse Point: {entry.path}")
                    if entry.is_dir(follow_symlinks=False):
                        stack.append(Path(entry.path))
                    elif entry.is_file(follow_symlinks=False):
                        total += int(est.st_size)
                        if total > MAX_STAGE_BYTES:
                            raise SandboxInputError(
                                f"Ordner ist zu groß ({total:,} Bytes; Grenze {MAX_STAGE_BYTES:,}).")
                    else:
                        raise SandboxInputError(f"Ordner enthält eine Spezialdatei: {entry.path}")
        except OSError as exc:
            if isinstance(exc, SandboxInputError):
                raise
            raise SandboxInputError(f"Ordner nicht vollständig lesbar: {current}: {exc}") from exc
    return {"kind": "dir", "size": total, "entries": entries}


def ensure_stage_space(jobdir, info):
    """Prüft vor dem Kopieren, dass die Platte nicht vollläuft."""
    try:
        free = shutil.disk_usage(jobdir).free
    except OSError:
        return
    need = int(info.get("size", 0)) + STAGE_RESERVE_BYTES
    if need > free:
        raise SandboxInputError(
            f"Nicht genug freier Speicher für die Sandbox: {need:,} Bytes nötig, "
            f"{free:,} Bytes frei.")


# Nur diese Variablen sieht der Worker. Secrets, Proxy-Zugänge und DGKN-* bleiben in der App.
_WORKER_ENV_KEYS = frozenset({
    "SYSTEMROOT", "WINDIR", "SYSTEMDRIVE", "COMSPEC", "PATHEXT", "PATH",
    "OS", "PROCESSOR_ARCHITECTURE", "NUMBER_OF_PROCESSORS",
    "PROGRAMDATA", "PROGRAMFILES", "PROGRAMFILES(X86)",
    "COMMONPROGRAMFILES", "COMMONPROGRAMFILES(X86)",
    "USERPROFILE", "HOMEDRIVE", "HOMEPATH", "LOCALAPPDATA",
})


def worker_env(jobdir):
    """Minimale, bereinigte Umgebung für den Worker (keine API-Keys oder Tokens)."""
    env = {}
    for key, value in os.environ.items():
        if key.upper() in _WORKER_ENV_KEYS and value:
            env[key] = value
    tmp = str(Path(jobdir) / "tmp")
    env.update(TEMP=tmp, TMP=tmp, PYTHONDONTWRITEBYTECODE="1",
               PYTHONIOENCODING="utf-8", PYTHONUTF8="1", QT_QPA_PLATFORM="offscreen")
    return env


def _safe_rmtree(root):
    """Löscht einen Job-Ordner, ohne Links oder Junctions zu folgen."""
    p = Path(root)
    st = os.lstat(p)
    if _is_link_or_reparse(st):
        if stat.S_ISDIR(st.st_mode):
            os.rmdir(p)
        else:
            os.unlink(p)
        return
    if not stat.S_ISDIR(st.st_mode):
        os.unlink(p)
        return
    with os.scandir(p) as it:
        children = []
        for entry in it:
            children.append((entry.path, entry.stat(follow_symlinks=False),
                             entry.is_dir(follow_symlinks=False)))
    for path, est, is_dir in children:
        if _is_link_or_reparse(est):
            if is_dir:
                os.rmdir(path)
            else:
                os.unlink(path)
        elif is_dir:
            _safe_rmtree(path)
        else:
            os.unlink(path)
    os.rmdir(p)


def _is_job_dir_name(name):
    return len(name) == 32 and all(c in "0123456789abcdef" for c in name)


def _ensure_jobs_root():
    """Der Job-Stamm darf kein Link/Reparse Point sein, sonst schreibt die App woandershin."""
    root = jobs_root()
    root.mkdir(parents=True, exist_ok=True)
    st = os.lstat(root)
    if _is_link_or_reparse(st) or not stat.S_ISDIR(st.st_mode):
        raise OSError("Sandbox-Job-Ordner ist ein Link oder Reparse Point; Analyse verweigert")
    return root


# ─── Win32-Strukturen ────────────────────────────────────────────────────────
if IS_WINDOWS:
    k32 = ctypes.WinDLL("kernel32", use_last_error=True)
    adv = ctypes.WinDLL("advapi32", use_last_error=True)

    class IO_COUNTERS(ctypes.Structure):
        _fields_ = [(n, ctypes.c_ulonglong) for n in (
            "ReadOperationCount", "WriteOperationCount", "OtherOperationCount",
            "ReadTransferCount", "WriteTransferCount", "OtherTransferCount")]

    class JOBOBJECT_BASIC_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [("PerProcessUserTimeLimit", ctypes.c_int64),
                    ("PerJobUserTimeLimit", ctypes.c_int64),
                    ("LimitFlags", wintypes.DWORD),
                    ("MinimumWorkingSetSize", ctypes.c_size_t),
                    ("MaximumWorkingSetSize", ctypes.c_size_t),
                    ("ActiveProcessLimit", wintypes.DWORD),
                    ("Affinity", ctypes.c_size_t),
                    ("PriorityClass", wintypes.DWORD),
                    ("SchedulingClass", wintypes.DWORD)]

    class JOBOBJECT_EXTENDED_LIMIT_INFORMATION(ctypes.Structure):
        _fields_ = [("BasicLimitInformation", JOBOBJECT_BASIC_LIMIT_INFORMATION),
                    ("IoInfo", IO_COUNTERS),
                    ("ProcessMemoryLimit", ctypes.c_size_t),
                    ("JobMemoryLimit", ctypes.c_size_t),
                    ("PeakProcessMemoryUsed", ctypes.c_size_t),
                    ("PeakJobMemoryUsed", ctypes.c_size_t)]

    class STARTUPINFOW(ctypes.Structure):
        _fields_ = [("cb", wintypes.DWORD), ("lpReserved", wintypes.LPWSTR), ("lpDesktop", wintypes.LPWSTR),
                    ("lpTitle", wintypes.LPWSTR), ("dwX", wintypes.DWORD), ("dwY", wintypes.DWORD),
                    ("dwXSize", wintypes.DWORD), ("dwYSize", wintypes.DWORD),
                    ("dwXCountChars", wintypes.DWORD), ("dwYCountChars", wintypes.DWORD),
                    ("dwFillAttribute", wintypes.DWORD), ("dwFlags", wintypes.DWORD),
                    ("wShowWindow", wintypes.WORD), ("cbReserved2", wintypes.WORD),
                    ("lpReserved2", ctypes.c_void_p), ("hStdInput", wintypes.HANDLE),
                    ("hStdOutput", wintypes.HANDLE), ("hStdError", wintypes.HANDLE)]

    class PROCESS_INFORMATION(ctypes.Structure):
        _fields_ = [("hProcess", wintypes.HANDLE), ("hThread", wintypes.HANDLE),
                    ("dwProcessId", wintypes.DWORD), ("dwThreadId", wintypes.DWORD)]

    class STARTUPINFOEXW(ctypes.Structure):
        _fields_ = [("StartupInfo", STARTUPINFOW), ("lpAttributeList", ctypes.c_void_p)]

    class SID_AND_ATTRIBUTES(ctypes.Structure):
        _fields_ = [("Sid", ctypes.c_void_p), ("Attributes", wintypes.DWORD)]

    class TOKEN_MANDATORY_LABEL(ctypes.Structure):
        _fields_ = [("Label", SID_AND_ATTRIBUTES)]

    k32.CreateJobObjectW.restype = wintypes.HANDLE
    k32.CreateJobObjectW.argtypes = [ctypes.c_void_p, wintypes.LPCWSTR]
    k32.SetInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    k32.AssignProcessToJobObject.argtypes = [wintypes.HANDLE, wintypes.HANDLE]
    k32.TerminateJobObject.argtypes = [wintypes.HANDLE, wintypes.UINT]
    k32.ResumeThread.argtypes = [wintypes.HANDLE]
    k32.ResumeThread.restype = wintypes.DWORD
    k32.WaitForSingleObject.argtypes = [wintypes.HANDLE, wintypes.DWORD]
    k32.WaitForSingleObject.restype = wintypes.DWORD
    k32.GetExitCodeProcess.argtypes = [wintypes.HANDLE, ctypes.POINTER(wintypes.DWORD)]
    k32.CloseHandle.argtypes = [wintypes.HANDLE]
    k32.TerminateProcess.argtypes = [wintypes.HANDLE, wintypes.UINT]
    k32.LocalFree.argtypes = [ctypes.c_void_p]
    k32.GetCurrentProcess.restype = wintypes.HANDLE
    k32.CreateProcessW.argtypes = [wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p, ctypes.c_void_p,
                                   wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p, wintypes.LPCWSTR,
                                   ctypes.POINTER(STARTUPINFOW), ctypes.POINTER(PROCESS_INFORMATION)]
    k32.QueryInformationJobObject.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p,
                                              wintypes.DWORD, ctypes.c_void_p]
    adv.OpenProcessToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.POINTER(wintypes.HANDLE)]
    adv.DuplicateTokenEx.argtypes = [wintypes.HANDLE, wintypes.DWORD, ctypes.c_void_p, ctypes.c_int,
                                     ctypes.c_int, ctypes.POINTER(wintypes.HANDLE)]
    adv.ConvertStringSidToSidW.argtypes = [wintypes.LPCWSTR, ctypes.POINTER(ctypes.c_void_p)]
    adv.GetLengthSid.argtypes = [ctypes.c_void_p]
    adv.GetLengthSid.restype = wintypes.DWORD
    adv.SetTokenInformation.argtypes = [wintypes.HANDLE, ctypes.c_int, ctypes.c_void_p, wintypes.DWORD]
    adv.CreateProcessAsUserW.argtypes = [wintypes.HANDLE, wintypes.LPCWSTR, wintypes.LPWSTR, ctypes.c_void_p,
                                         ctypes.c_void_p, wintypes.BOOL, wintypes.DWORD, ctypes.c_void_p,
                                         wintypes.LPCWSTR, ctypes.POINTER(STARTUPINFOW),
                                         ctypes.POINTER(PROCESS_INFORMATION)]
    adv.CreateRestrictedToken.argtypes = [wintypes.HANDLE, wintypes.DWORD, wintypes.DWORD, ctypes.c_void_p,
                                          wintypes.DWORD, ctypes.c_void_p, wintypes.DWORD, ctypes.c_void_p,
                                          ctypes.POINTER(wintypes.HANDLE)]
    adv.CreateRestrictedToken.restype = wintypes.BOOL

# Konstanten
CREATE_SUSPENDED = 0x4
CREATE_UNICODE_ENVIRONMENT = 0x400
CREATE_NO_WINDOW = 0x08000000
BELOW_NORMAL_PRIORITY_CLASS = 0x4000
JOB_LIMIT_PROCESS_TIME = 0x2
JOB_LIMIT_ACTIVE_PROCESS = 0x8
JOB_LIMIT_PRIORITY_CLASS = 0x20
JOB_LIMIT_PROCESS_MEMORY = 0x100
JOB_LIMIT_JOB_MEMORY = 0x200
DISABLE_MAX_PRIVILEGE = 0x1
JOB_LIMIT_DIE_ON_UNHANDLED_EXCEPTION = 0x400
JOB_LIMIT_KILL_ON_JOB_CLOSE = 0x2000
JOB_UI_ALL = 0xFF   # Handles, Clipboard lesen/schreiben, Systemparameter, Anzeige, Atome, Desktop, Abmelden
LOW_INTEGRITY_SID = "S-1-16-4096"


def _err(what):
    return OSError(ctypes.get_last_error(), f"{what} fehlgeschlagen")


def _create_job():
    job = k32.CreateJobObjectW(None, None)
    if not job:
        raise _err("CreateJobObject")
    info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    b = info.BasicLimitInformation
    b.LimitFlags = (JOB_LIMIT_ACTIVE_PROCESS | JOB_LIMIT_PROCESS_MEMORY | JOB_LIMIT_JOB_MEMORY |
                    JOB_LIMIT_PROCESS_TIME | JOB_LIMIT_KILL_ON_JOB_CLOSE |
                    JOB_LIMIT_DIE_ON_UNHANDLED_EXCEPTION | JOB_LIMIT_PRIORITY_CLASS)
    b.ActiveProcessLimit = 1
    b.PerProcessUserTimeLimit = CPU_TIME_LIMIT * 10_000_000   # 100-ns-Einheiten
    b.PriorityClass = BELOW_NORMAL_PRIORITY_CLASS
    info.ProcessMemoryLimit = MEMORY_LIMIT
    info.JobMemoryLimit = MEMORY_LIMIT
    if not k32.SetInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info)):
        k32.CloseHandle(job)
        raise _err("SetInformationJobObject(limits)")
    ui = wintypes.DWORD(JOB_UI_ALL)
    k32.SetInformationJobObject(job, 4, ctypes.byref(ui), ctypes.sizeof(ui))
    return job


def _low_integrity_token():
    """
    Eingeschränktes Token für den Low-IL-Worker: alle Privilegien außer
    SeChangeNotifyPrivilege sind entfernt, die Integritätsstufe ist Low.

    Das Token entsteht direkt aus dem Prozess-Token, nicht aus einer Kopie. Nur
    dann gilt es für Windows als eingeschränkte Version des eigenen Tokens, und
    CreateProcessAsUser braucht kein SeAssignPrimaryToken-Recht (Fehler 1314).
    """
    tok, sid = wintypes.HANDLE(), ctypes.c_void_p()
    restricted = wintypes.HANDLE()
    # TOKEN_DUPLICATE | TOKEN_QUERY | TOKEN_ASSIGN_PRIMARY | TOKEN_ADJUST_DEFAULT
    if not adv.OpenProcessToken(k32.GetCurrentProcess(), 0x2 | 0x8 | 0x1 | 0x80, ctypes.byref(tok)):
        raise _err("OpenProcessToken")
    try:
        # DISABLE_MAX_PRIVILEGE: alle Privilegien außer SeChangeNotifyPrivilege entfernen.
        # Ohne diesen Schritt könnte der Low-IL-Worker z. B. Debug- oder Backup-Rechte behalten.
        if not adv.CreateRestrictedToken(tok, DISABLE_MAX_PRIVILEGE, 0, None, 0, None, 0, None,
                                         ctypes.byref(restricted)):
            raise _err("CreateRestrictedToken")
        if not adv.ConvertStringSidToSidW(LOW_INTEGRITY_SID, ctypes.byref(sid)):
            raise _err("ConvertStringSidToSid")
        tml = TOKEN_MANDATORY_LABEL()
        tml.Label.Sid = sid
        tml.Label.Attributes = 0x20   # SE_GROUP_INTEGRITY
        size = ctypes.sizeof(tml) + adv.GetLengthSid(sid)
        if not adv.SetTokenInformation(restricted, 25, ctypes.byref(tml), size):   # TokenIntegrityLevel
            raise _err("SetTokenInformation")
        out = restricted
        restricted = wintypes.HANDLE()
        return out
    finally:
        if restricted:
            k32.CloseHandle(restricted)
        k32.CloseHandle(tok)
        if sid:
            k32.LocalFree(sid)


def _env_block(env):
    s = "".join(f"{k}={v}\0" for k, v in sorted(env.items(), key=lambda kv: kv[0].upper())) + "\0"
    return ctypes.create_unicode_buffer(s)


def _spawn_appcontainer(cmdline, flags, block, jobdir, job):
    """Worker im AppContainer ohne Capabilities starten (kein Netz). → PROCESS_INFORMATION"""
    from core import appcontainer as ac
    buf, caps, psid = ac.startup_attributes()
    try:
        six = STARTUPINFOEXW()
        six.StartupInfo.cb = ctypes.sizeof(six)
        six.lpAttributeList = ctypes.addressof(buf)
        pi = PROCESS_INFORMATION()
        ok = k32.CreateProcessW(None, cmdline, None, None, False, flags | ac.EXTENDED_STARTUPINFO_PRESENT,
                                block, str(jobdir), ctypes.cast(ctypes.pointer(six), ctypes.POINTER(STARTUPINFOW)),
                                ctypes.byref(pi))
        if not ok:
            raise _err("CreateProcess(AppContainer)")
        return pi
    finally:
        ac.release(buf, psid)
        del caps


def _spawn(cmd, jobdir, low_integrity=True, appcontainer=False):
    """
    Startet den Worker angehalten, steckt ihn ins Job Object, lässt ihn dann laufen.
    Fail-closed: ohne AppContainer oder nachweislich eingeschränktes Low-IL-Token
    wird kein Worker gestartet. Ein Medium-Integrity-Fallback gibt es nicht mehr.
    """
    tmp = str(jobdir / "tmp")
    os.makedirs(tmp, exist_ok=True)
    block = _env_block(worker_env(jobdir))
    cmdline = ctypes.create_unicode_buffer(subprocess.list2cmdline(cmd))
    si = STARTUPINFOW()
    si.cb = ctypes.sizeof(si)
    pi = PROCESS_INFORMATION()
    flags = CREATE_SUSPENDED | CREATE_UNICODE_ENVIRONMENT | CREATE_NO_WINDOW
    job = _create_job()
    token = None
    try:
        if appcontainer:
            pi = _spawn_appcontainer(cmdline, flags, block, jobdir, job)
            if not k32.AssignProcessToJobObject(job, pi.hProcess):
                e = _err("AssignProcessToJobObject")
                k32.TerminateProcess(pi.hProcess, 1)
                raise e
            k32.ResumeThread(pi.hThread)
            k32.CloseHandle(pi.hThread)
            return job, pi.hProcess, "appcontainer"
        if not low_integrity:
            raise OSError("Worker ohne Low Integrity wird aus Sicherheitsgründen nicht gestartet")
        token = _low_integrity_token()
        if not adv.CreateProcessAsUserW(token, None, cmdline, None, None, False, flags, block,
                                        str(jobdir), ctypes.byref(si), ctypes.byref(pi)):
            raise _err("CreateProcessAsUser(Low Integrity)")
        if not k32.AssignProcessToJobObject(job, pi.hProcess):
            e = _err("AssignProcessToJobObject")
            k32.TerminateProcess(pi.hProcess, 1)
            raise e
        k32.ResumeThread(pi.hThread)
        k32.CloseHandle(pi.hThread)
        return job, pi.hProcess, "low"
    except Exception:
        k32.CloseHandle(job)
        raise
    finally:
        if token:
            k32.CloseHandle(token)


def _peak_memory(job):
    info = JOBOBJECT_EXTENDED_LIMIT_INFORMATION()
    if k32.QueryInformationJobObject(job, 9, ctypes.byref(info), ctypes.sizeof(info), None):
        return info.PeakProcessMemoryUsed
    return None


class SandboxRun:
    """Ergebnis eines Sandbox-Laufs (roh)."""

    def __init__(self):
        self.exit_code = None
        self.timed_out = False
        self.integrity = None
        self.peak_memory = None
        self.seconds = 0.0
        self.jobdir = None
        self.staged = {}               # Originalpfad → Kopie im Job-Ordner (AppContainer)
        self.violation = None          # Grund, falls der Lauf wegen einer Grenze beendet wurde


def run_worker(args, progress_fn=None, timeout=WALL_TIMEOUT, low_integrity=True, appcontainer=False, stage=()):
    """
    Startet main.py im Worker-Modus in der Sandbox und wartet auf das Ende.
    appcontainer=True: ohne Netzwerk; die Argumente an den Positionen `stage` sind Dateien,
    die dafür in den Job-Ordner kopiert werden (der Container darf Nutzerdateien nicht lesen).
    """
    cleanup_old_jobs()
    jobdir = _ensure_jobs_root() / uuid.uuid4().hex
    jobdir.mkdir(parents=True)
    run = SandboxRun()
    run.jobdir = jobdir
    args = list(args)
    run.staged = {}
    t0 = time.monotonic()
    try:
        if appcontainer:
            from core import appcontainer as ac
            for i in stage:
                run.staged[args[i]] = ac.stage_file(args[i], jobdir)
                args[i] = run.staged[args[i]]
        cmd = worker_command(*args, str(jobdir))
        job, proc, run.integrity = _spawn(cmd, jobdir, low_integrity, appcontainer)
    except Exception:
        # Start fehlgeschlagen (Staging oder CreateProcess): der eben angelegte
        # Job-Ordner wird nie benutzt und bleibt sonst bis zur 24-h-Aufräumung liegen.
        try:
            _safe_rmtree(jobdir)
        except OSError:
            shutil.rmtree(jobdir, ignore_errors=True)
        raise
    prog_file, prog_pos = jobdir / "progress.jsonl", 0
    last_disk_check = t0
    try:
        while True:
            if k32.WaitForSingleObject(proc, 200) == 0:   # WAIT_OBJECT_0
                break
            if progress_fn and prog_file.exists():
                try:
                    prog_size = prog_file.stat().st_size
                except OSError:
                    prog_size = 0
                if prog_size > MAX_PROGRESS_BYTES:
                    run.violation = (f"Fortschrittsdatei überschreitet das Limit "
                                     f"({MAX_PROGRESS_BYTES:,} Bytes) – Analyse beendet")
                    k32.TerminateJobObject(job, 0xDEAD)
                    k32.WaitForSingleObject(proc, 5000)
                    break
                try:
                    with open(prog_file, "r", encoding="utf-8", errors="replace") as f:
                        f.seek(prog_pos)
                        for line in f:
                            try:
                                p = json.loads(line)
                                progress_fn(p["label"], p["value"])
                            except (ValueError, KeyError, TypeError):
                                pass
                        prog_pos = f.tell()
                except OSError:
                    pass
            now = time.monotonic()
            if now - last_disk_check >= 1:
                last_disk_check = now
                try:
                    free = shutil.disk_usage(jobdir).free
                except OSError:
                    free = None
                if free is not None and free < STAGE_RESERVE_BYTES:
                    run.violation = (f"Weniger als {STAGE_RESERVE_BYTES >> 20} MiB frei – "
                                     "Analyse beendet, damit die Platte nicht vollläuft")
                    k32.TerminateJobObject(job, 0xDEAD)
                    k32.WaitForSingleObject(proc, 5000)
                    break
            if now - t0 > timeout:
                run.timed_out = True
                k32.TerminateJobObject(job, 0xDEAD)
                k32.WaitForSingleObject(proc, 5000)
                break
        code = wintypes.DWORD()
        k32.GetExitCodeProcess(proc, ctypes.byref(code))
        run.exit_code = code.value
        run.peak_memory = _peak_memory(job)
    finally:
        k32.CloseHandle(proc)
        k32.CloseHandle(job)          # KILL_ON_JOB_CLOSE: nichts überlebt
        run.seconds = round(time.monotonic() - t0, 2)
    return run


def cleanup_old_jobs():
    try:
        root = _ensure_jobs_root()
    except OSError:
        return
    now = time.time()
    for d in root.iterdir():
        try:
            st = d.lstat()
            if not _is_job_dir_name(d.name) or not stat.S_ISDIR(st.st_mode):
                continue
            if _is_link_or_reparse(st):
                continue
            if now - st.st_mtime > JOB_MAX_AGE:
                _safe_rmtree(d)
        except OSError:
            pass


def available():
    return IS_WINDOWS


def _read_text_limited(path, limit, errors="strict"):
    """Liest höchstens `limit` Bytes. Eine größere Datei wird abgelehnt, nicht gekürzt."""
    with open(path, "rb") as f:
        data = f.read(int(limit) + 1)
    if len(data) > int(limit):
        raise OSError(f"{Path(path).name} ist zu groß (Grenze {int(limit):,} Bytes)")
    return data.decode("utf-8", errors)


def _read_json_limited(path, limit=MAX_RESULT_BYTES):
    return json.loads(_read_text_limited(path, limit))


# ─── Öffentliche API ─────────────────────────────────────────────────────────
def analyze_isolated(path, progress_fn=None, log_fn=None, timeout=WALL_TIMEOUT):
    """
    Wie engines.run_forensic(), aber vollständig im Sandbox-Worker.
    Liefert denselben Ergebnisvertrag plus result['sandbox'].
    """
    log = log_fn or (lambda m, l="INFO": None)
    raw_path = str(path)
    validate_input(raw_path)          # fail-closed: Links, Spezialdateien und Übergrößen bleiben draußen
    path = os.path.abspath(raw_path)  # nicht resolve(): keinen Link unbemerkt zum Ziel machen
    blocked = analysis_block_reason()
    if blocked:
        log(blocked, "ERR")
        return _fallback_result(path, None, blocked)
    if not available():
        from engines import run_forensic
        log("Sandbox nur unter Windows verfügbar – Analyse läuft im App-Prozess", "WARN")
        res = run_forensic(path, progress_fn, log_fn)
        res["sandbox"] = {"isolated": False, "reason": "platform"}
        return res

    try:
        run, net = _run_best([WORKER_FLAG, path], [1], progress_fn, timeout, log)
    except OSError as e:
        log(f"Sandbox konnte nicht starten ({e}) – Analyse abgebrochen", "ERR")
        return _fallback_result(path, None, f"Sandbox-Start fehlgeschlagen: {e}")

    info = {"isolated": True, "integrity": run.integrity, "process_limit": 1,
            "memory_limit": MEMORY_LIMIT, "cpu_limit_s": CPU_TIME_LIMIT, "wall_limit_s": timeout,
            "peak_memory": run.peak_memory, "seconds": run.seconds, "exit_code": run.exit_code,
            "jobdir": str(run.jobdir), "network": net}
    result_file = run.jobdir / "result.json"
    res = None
    if result_file.exists() and not run.timed_out:
        try:
            res = json.loads(remap_paths(
                _read_text_limited(result_file, MAX_RESULT_BYTES), run.staged))
        except (OSError, ValueError) as exc:
            run.violation = f"Ergebnisdatei nicht sicher lesbar: {exc}"
            res = None
        if not isinstance(res, dict):
            run.violation = "Ergebnisdatei hat kein gültiges JSON-Objekt"
            res = None
        if res is not None and run.staged:
            from core.utils import file_stat_snapshot
            res["file"] = file_stat_snapshot(path)        # Zeiten des Originals, nicht der Kopie
    if res is None:
        return _fallback_result(path, info, _violation_reason(run, info))
    if isinstance(res.get("magic"), list):
        res["magic"] = tuple(res["magic"])
    prev = run.jobdir / "preview.png"
    info["preview_png"] = None
    try:
        if prev.exists() and prev.stat().st_size <= MAX_PREVIEW_BYTES:
            info["preview_png"] = str(prev)
    except OSError:
        pass
    ptxt = run.jobdir / "preview.txt"
    info["preview_text"] = None
    try:
        if ptxt.exists():
            info["preview_text"] = _read_text_limited(
                ptxt, MAX_PREVIEW_TEXT_BYTES, errors="replace")[:20000]
    except OSError as exc:
        info["preview_text"] = f"(Vorschau nicht sicher lesbar: {exc})"[:20000]
    worker_sandbox = res.get("sandbox")
    if isinstance(worker_sandbox, dict) and worker_sandbox.get("violation"):
        info["violation"] = worker_sandbox["violation"]
    res["sandbox"] = info
    log(f"Sandbox beendet: {run.seconds}s · Integrität {run.integrity} · "
        f"Spitze {((run.peak_memory or 0) >> 20)} MiB", "OK")
    return res


def remap_paths(json_text, staged):
    """Pfade der Kopien im Job-Ordner im Ergebnis-JSON durch die Originalpfade ersetzen."""
    for orig, copy in staged.items():
        json_text = json_text.replace(json.dumps(copy)[1:-1], json.dumps(orig)[1:-1])
    return json_text


_SETUP_LOCK = threading.Lock()   # Starttest und Analyse richten den Container nur einmal ein


def _prepare_appcontainer(log):
    """
    Legt die AppContainer-SID an und gibt sie frei – derselbe Schritt wie vor jeder Analyse.

    Auf einer frischen Installation fehlen diese Rechte noch. Ohne sie kann der Worker weder
    Python lesen noch in den Job-Ordner schreiben, und er startet gar nicht erst.
    """
    from config.settings import DATA_DIR
    from core import appcontainer as ac
    if not ac.supported():
        raise OSError("AppContainer ist auf diesem Windows nicht verfügbar; "
                      "Analyse ohne Netzwerkblock wird verweigert")
    with _SETUP_LOCK:
        _sid, notes = ac.ensure_access(_ensure_jobs_root(), DATA_DIR / "appcontainer.json")
    for n in notes:
        log(f"AppContainer: {n}", "WARN")


def _run_best(args, stage, progress_fn, timeout, log):
    """
    AppContainer ohne Netzwerk ist Pflicht, solange SANDBOX_BLOCK_NETWORK gilt.
    Scheitert die Einrichtung, wird kein Low-IL-Worker mit Netzwerk gestartet
    (fail-closed). Nur wenn der Nutzer den Netzwerkblock ausdrücklich abschaltet,
    läuft der Low-IL-Worker. → (SandboxRun, Netzwerk-Status-Text)
    """
    from config.settings import SANDBOX_BLOCK_NETWORK
    if not SANDBOX_BLOCK_NETWORK:
        log("Starte isolierten Analyse-Prozess (Low Integrity · Job Object · Netzwerk erlaubt)", "WARN")
        return run_worker(args, progress_fn=progress_fn, timeout=timeout), "not blocked (disabled in settings)"
    try:
        _prepare_appcontainer(log)
        log("Starte isolierten Analyse-Prozess (AppContainer ohne Netzwerk · Job Object)", "INFO")
        run = run_worker(args, progress_fn=progress_fn, timeout=timeout, appcontainer=True, stage=stage)
        started = any((run.jobdir / n).exists() for n in
                      ("progress.jsonl", "result.json", "diff.json", "selftest.json", "mailbox.json", "worker.log"))
        if started or run.timed_out:
            return run, "blocked (AppContainer, no capabilities)"
        reason = f"worker did not start in AppContainer (exit 0x{(run.exit_code or 0):08X})"
        # Dieser Lauf wird verworfen – sein Job-Ordner bleibt sonst 24 h liegen
        try:
            _safe_rmtree(run.jobdir)
        except OSError:
            shutil.rmtree(run.jobdir, ignore_errors=True)
        raise OSError(reason)
    except (OSError, subprocess.SubprocessError) as e:
        raise OSError(f"AppContainer-Start fehlgeschlagen; Analyse ohne Netzwerkblock "
                      f"wird verweigert: {e}") from e


# ─── Starttest: beweist, dass die Sandbox wirklich blockiert ────────────────
_CHECK = {"state": "unknown", "at": None, "detail": "noch nicht geprüft", "probes": {}}


def sandbox_status():
    """Letztes Ergebnis von check_sandbox(). → dict(state, at, detail, probes, seconds)"""
    return dict(_CHECK)


def analysis_block_reason():
    """Blockiert nur ein nachweislich durchgebrochener Schutz, nicht eine fehlende Probe."""
    if _CHECK.get("state") == "failed":
        return ("Der Sandbox-Selbsttest ist fehlgeschlagen: " + str(_CHECK.get("detail") or "") +
                ". Die Analyse wird verweigert, bis der Schutz wieder steht.")
    return None


def check_sandbox(timeout=120, log=None):
    """
    Startet einen Worker im AppContainer und prüft vier Grenzen in einem Lauf:
    Kindprozess, Schreiben ins Profil, Registry, Netzwerk.

    → dict(state, at, detail, probes, seconds)
    state: verified | failed | error | unavailable
    "failed" heißt: eine Sonde ist durchgekommen. Dann blockiert die App Analysen.
    "error" heißt: die Probe konnte nicht laufen; die Analyse selbst bleibt fail-closed.
    """
    global _CHECK
    import datetime as _dt
    log = log or (lambda m, l="INFO": None)
    stamp = _dt.datetime.now().astimezone().isoformat(timespec="seconds")
    if not IS_WINDOWS or not available():
        _CHECK = {"state": "unavailable", "at": stamp, "probes": {},
                  "detail": "Sandbox nur unter Windows verfügbar"}
        return dict(_CHECK)
    t0 = time.monotonic()
    try:
        # Erstinstallation: erst die Freigaben der Container-SID herstellen, genau wie eine
        # Analyse es tut. Ohne diesen Schritt startet der Worker nicht und der Starttest
        # meldete einen Fehler, obwohl die Sandbox in Ordnung ist.
        _prepare_appcontainer(log)
        log("Sandbox-Selbsttest: starte Worker im AppContainer", "INFO")
        run = run_worker([SELFTEST_FLAG, "all"], timeout=timeout, appcontainer=True)
        path = run.jobdir / "selftest.json"
        if run.integrity != "appcontainer":
            raise OSError(f"Selbsttest lief nicht im AppContainer (Integrität: {run.integrity})")
        if run.timed_out:
            raise OSError(f"Selbsttest nach {timeout} s abgebrochen (Zeitlimit)" + _worker_log_tail(run.jobdir))
        if not path.exists():
            raise OSError(f"Selbsttest hat kein Ergebnis geschrieben (Code 0x{(run.exit_code or 0):08X})"
                          + _worker_log_tail(run.jobdir))
        data = _read_json_limited(path, 1 << 20)
        probes = data.get("probes") if isinstance(data, dict) else None
        if not isinstance(probes, dict) or not probes:
            raise ValueError("Selbsttest-Ergebnis hat keine Sonden")
        bad = [n for n, p in probes.items() if not isinstance(p, dict) or p.get("blocked") is not True]
        _CHECK = {"state": "failed" if bad else "verified", "at": stamp, "probes": probes,
                  "detail": ("nicht blockiert: " + ", ".join(bad)) if bad else "alle Sonden blockiert",
                  "seconds": round(time.monotonic() - t0, 1)}
    except Exception as exc:
        _CHECK = {"state": "error", "at": stamp, "probes": {},
                  "detail": f"Selbsttest nicht ausführbar: {exc}",
                  "seconds": round(time.monotonic() - t0, 1)}
    log(f"Sandbox-Selbsttest: {_CHECK['state']} – {_CHECK['detail']}",
        "OK" if _CHECK["state"] == "verified" else "WARN")
    return dict(_CHECK)


def diff_isolated(a, b, timeout=WALL_TIMEOUT):
    """Inhaltsvergleich zweier Dateien im Sandbox-Worker. → (diff-dict, heatmap_png_pfad | None)"""
    for p in (a, b):
        try:
            validate_input(p)
        except OSError as exc:
            raise SandboxInputError(f"Vergleich abgelehnt: {exc}") from exc
    a, b = os.path.abspath(str(a)), os.path.abspath(str(b))
    if not available():
        import tempfile
        from engines.diff import content_diff
        png = Path(tempfile.mkdtemp(prefix="sentinel_diff_")) / "diff.png"
        res = content_diff(a, b, out_png=str(png))
        res["sandbox"] = {"isolated": False, "reason": "platform"}
        return res, (str(png) if png.exists() else None)
    run, net = _run_best([DIFF_FLAG, a, b], [1, 2], None, timeout, lambda m, l="INFO": None)
    out = run.jobdir / "diff.json"
    if run.timed_out or not out.exists():
        return {"error": _violation_reason(run, {"wall_limit_s": timeout}),
                "sandbox": {"isolated": True, "violation": True}}, None
    try:
        res = _read_json_limited(out, MAX_RESULT_BYTES)
    except (OSError, ValueError) as exc:
        return {"error": f"Vergleichsergebnis nicht sicher lesbar: {exc}",
                "sandbox": {"isolated": True, "violation": True}}, None
    if not isinstance(res, dict):
        return {"error": "Vergleichsergebnis hat kein gültiges JSON-Objekt",
                "sandbox": {"isolated": True, "violation": True}}, None
    res["sandbox"] = {"isolated": True, "integrity": run.integrity, "seconds": run.seconds, "network": net}
    png = run.jobdir / "diff.png"
    png_path = None
    try:
        if png.exists() and png.stat().st_size <= MAX_PREVIEW_BYTES:
            png_path = str(png)
    except OSError:
        pass
    return res, png_path


def mailbox_isolated(path, dest_root, timeout=1800):
    """
    Postfach in .eml-Dateien zerlegen (Low-IL-Worker; das Zerlegen parst nicht vertrauenswürdigen
    Inhalt). Die Mails werden danach nach dest_root/<name>_<zeit>/ verschoben (bleiben erhalten).
    → (index-dict, ordner_der_mails)
    """
    import datetime as _dt
    raw_path = str(path)
    try:
        validate_input(raw_path, allow_dir=True)
    except OSError as exc:
        raise SandboxInputError(f"Postfach abgelehnt: {exc}") from exc
    path = os.path.abspath(raw_path)
    target = Path(dest_root) / f"{Path(path).stem[:40]}_{_dt.datetime.now():%Y%m%d_%H%M%S}"
    if not available():
        import tempfile
        from engines.mailbox_split import split
        tmp = Path(tempfile.mkdtemp(prefix="sentinel_mbox_"))
        res = split(path, tmp / "mails")
        res["sandbox"] = {"isolated": False, "reason": "platform"}
        src = tmp / "mails"
    else:
        # wie jede Analyse: AppContainer ohne Netz ist Pflicht (Postfach wird in den Job-Ordner
        # kopiert); bei Startproblemen wird fail-closed abgebrochen.
        run, _net = _run_best([MAILBOX_FLAG, path], [1], None, timeout, lambda m, l="INFO": None)
        out = run.jobdir / "mailbox.json"
        if run.timed_out or not out.exists():
            return {"messages": [], "errors": [_violation_reason(run, {"wall_limit_s": timeout})
                                               + _worker_log_tail(run.jobdir)]}, None
        try:
            res = _read_json_limited(out, MAX_RESULT_BYTES)
        except (OSError, ValueError) as exc:
            return {"messages": [], "errors": [f"Postfach-Ergebnis nicht sicher lesbar: {exc}"]}, None
        if not isinstance(res, dict):
            return {"messages": [], "errors": ["Postfach-Ergebnis hat kein gültiges JSON-Objekt"]}, None
        res["sandbox"] = {"isolated": True, "integrity": run.integrity}
        src = run.jobdir / "mails"
        if src.exists():
            try:
                validate_input(src, allow_dir=True)
            except OSError as exc:
                try:
                    _safe_rmtree(src)
                except OSError:
                    pass
                return {"messages": [], "errors": [f"Postfach-Ausgabe abgelehnt: {exc}"]}, None
    target.parent.mkdir(parents=True, exist_ok=True)
    if src.exists():
        shutil.move(str(src), str(target))
    return res, (str(target) if target.exists() else None)


def _worker_log_tail(jobdir, n=600):
    """Letzte Zeilen des Worker-Logs – damit ein Fehlschlag in der Sandbox einen Grund nennt."""
    p = Path(jobdir) / "worker.log"
    try:
        size = p.stat().st_size
        with open(p, "rb") as f:
            f.seek(max(0, size - 8192))
            tail = f.read(8192).decode("utf-8", "replace").strip()[-n:]
    except OSError:
        return ""
    return f"\n{tail}" if tail else ""


def _violation_reason(run, info):
    if getattr(run, "violation", None):
        return run.violation
    if run.timed_out:
        return f"Zeitlimit ({info['wall_limit_s']} s) überschritten – Analyse zwangsbeendet"
    peak = run.peak_memory or 0
    if peak >= MEMORY_LIMIT * 0.95:
        return f"Speicherlimit ({MEMORY_LIMIT >> 30} GiB) erreicht – Bombe/Speicherangriff?"
    if run.exit_code in (0xDEAD,):
        return "Worker wurde beendet"
    return f"Analyse-Prozess abgestürzt (Code 0x{(run.exit_code or 0):08X}) – präparierte Datei?"


def _fallback_result(path, info, reason):
    """Minimalbericht aus sicheren Operationen (Hash + Kopfbytes), wenn der Worker scheitert."""
    import datetime
    from core.utils import all_hashes, file_stat_snapshot
    from core.filetype import identify
    from engines.score_engine import ScoreEngine
    finding = {"code": "sandbox_violation", "desc": reason, "severity": "CRIT", "source": "sandbox"}
    score = ScoreEngine().score_findings([finding])
    ft = identify(path, deep=False)
    return {
        "ok": True, "kind": ft["category"], "file": file_stat_snapshot(path), "hashes": all_hashes(path),
        "magic": (ft["category"], ft["subtype"], ""), "filetype": ft,
        "report": {"sandbox_error": reason}, "score": score,
        "threat": {"verdict": score["level"], "score": score["score"], "critical": 1, "warnings": 0,
                   "families": ["Sandbox"], "headline": reason},
        "error": None, "timestamp": datetime.datetime.now().isoformat(sep=" ", timespec="seconds"),
        "sandbox": dict(info or {"isolated": True}, violation=reason),
    }
