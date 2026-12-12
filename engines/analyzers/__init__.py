"""
Registry aller Analysatoren. Neuer Dateityp = neues Modul + Eintrag hier.
Reihenfolge: baseline zuerst (teilt IOCs), YARA zuletzt.
"""
from .base import FileContext, run_all
from .artifacts import ArtifactAnalyzer
from .baseline import BaselineAnalyzer
from .archive import ArchiveAnalyzer
from .pe import PEAnalyzer
from .elf import ElfAnalyzer
from .script import ScriptAnalyzer
from .web import WebAnalyzer
from .lnk import LnkAnalyzer
from .rtf import RtfAnalyzer
from .mail import EmailAnalyzer
from .sqlite import SqliteAnalyzer
from .yara_scan import YaraAnalyzer
from .photo import PhotoAnalyzer
from .lineage import LineageAnalyzer
from .registry import RegistryAnalyzer
from .evtx import EvtxAnalyzer
from .apk import ApkAnalyzer
from .macho import MachOAnalyzer
from .browser import BrowserAnalyzer


def default_analyzers():
    return [
        BaselineAnalyzer(),
        ArtifactAnalyzer(),
        PhotoAnalyzer(),
        LineageAnalyzer(),
        ArchiveAnalyzer(),
        PEAnalyzer(),
        ElfAnalyzer(),
        RegistryAnalyzer(),
        EvtxAnalyzer(),
        ApkAnalyzer(),
        MachOAnalyzer(),
        ScriptAnalyzer(),
        WebAnalyzer(),
        LnkAnalyzer(),
        RtfAnalyzer(),
        EmailAnalyzer(),
        SqliteAnalyzer(),
        BrowserAnalyzer(),
        YaraAnalyzer(),
    ]


__all__ = ["FileContext", "run_all", "default_analyzers"]
