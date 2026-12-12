"""
╔══════════════════════════════════════════════════════════════╗
║     SHARED QT STYLESHEETS — APPLE-GLOSSY DARK GLASS          ║
║  Glas-Panels (Radius 12) · Lichtkante oben · Hairline-Rahmen ║
║  · Accent-Ring bei Hover/Fokus · Mono-Typografie             ║
╚══════════════════════════════════════════════════════════════╝
"""
from config.settings import T, FONT_MONO, FONT_MONO_ALT

# Glanz-Bausteine. Qt liest #AARRGGBB, also Alpha zuerst – so bleibt der
# Glas-Effekt auch ohne box-shadow (den Qt-Stylesheets nicht kennen).
GLASS_TOP  = "#1affffff"   # weißer Glanz oben (≈10 %)
GLASS_MID  = "#0affffff"   # halber Glanz (≈4 %)
HAIRLINE   = "#1fffffff"   # Lichtkante (≈12 %)
HAIRLINE_2 = "#0dffffff"   # ruhige Kante (≈5 %)
RING       = "#3335ff8a"   # Accent-Ring, transparentes Phosphor-Grün
WASH       = "#1f35ff8a"   # Auswahl-Wäsche in Listen
GLOSS_BTN_TOP = "#1f2b3a"  # hellster Button-Stop
GLOSS_BTN_MID = "#161e28"
GLOSS_BTN_LOW = "#0f151d"


def qss_main():
    """Global stylesheet applied to the QApplication."""
    return f"""
    * {{
        font-family: "{FONT_MONO}", "{FONT_MONO_ALT}", "DejaVu Sans Mono", monospace;
        color: {T['text']};
        outline: 0;
    }}

    QMainWindow, QWidget#RootFrame, QStackedWidget#ContentStack {{
        background: {T['bg']};
    }}

    QToolTip {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #161e28, stop:1 {T['card']});
        color: {T['text_hot']};
        border: 1px solid {T['border_hot']};
        border-top: 1px solid {HAIRLINE};
        border-radius: 8px;
        padding: 6px 9px;
        font-size: 8pt;
    }}

    QDialog, QMessageBox {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {T['bg_alt']}, stop:1 {T['bg']});
    }}

    /* ── Custom title bar ──────────────────────────────────────────── */
    QWidget#TitleBar {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #18212c, stop:0.55 {T['bg_alt']}, stop:1 {T['bg']});
        border-bottom: 1px solid {T['border']};
    }}
    QLabel#TitleText {{
        color: {T['accent']};
        font-weight: bold;
        letter-spacing: 2px;
        padding-left: 8px;
    }}
    QLabel#TitleVersion {{
        color: {T['text_mute']};
        font-size: 8pt;
        padding-left: 10px;
    }}
    QPushButton#WinBtn {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {GLASS_MID}, stop:1 transparent);
        color: {T['text_dim']};
        border: 1px solid transparent;
        border-radius: 7px;
        min-width: 38px;
        min-height: 26px;
        font-size: 13pt;
    }}
    QPushButton#WinBtn:hover {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #26333f, stop:1 {T['card_hover']});
        border: 1px solid {HAIRLINE};
        color: {T['text_hot']};
    }}
    QPushButton#WinBtn:pressed {{ background: {T['bg']}; border-color: {T['border_hot']}; }}
    QPushButton#WinBtnClose:hover {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #ff6a80, stop:1 {T['err']});
        border: 1px solid #ff8b9c;
        color: #ffffff;
    }}

    /* ── Panels & Cards (Glas) ─────────────────────────────────────── */
    QFrame#Panel {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #1b2531, stop:0.45 {T['panel']}, stop:1 {T['bg_alt']});
        border: 1px solid {T['border']};
        border-top: 1px solid #2affffff;
        border-radius: 12px;
    }}
    QFrame#Card {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #1e2a36, stop:1 {T['card']});
        border: 1px solid {T['border']};
        border-top: 1px solid {HAIRLINE_2};
        border-radius: 10px;
    }}
    QFrame#Card:hover {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #1d2833, stop:1 {T['card_hover']});
        border: 1px solid {T['border_hot']};
        border-top: 1px solid {HAIRLINE};
    }}
    QFrame#CardHot {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #17232a, stop:1 {T['card']});
        border: 1px solid {T['accent_dim']};
        border-top: 1px solid {HAIRLINE};
        border-radius: 10px;
    }}
    QFrame#Divider {{
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 transparent, stop:0.5 {T['border_hot']}, stop:1 transparent);
        border: none;
        max-height: 1px;
    }}
    QLabel#CardTitle {{
        color: {T['cyan']};
        font-size: 8pt;
        letter-spacing: 2px;
        font-weight: bold;
        padding: 2px;
    }}
    QLabel#CardValue {{
        color: {T['accent']};
        font-size: 19pt;
        font-weight: bold;
    }}
    QLabel#CardSub {{
        color: {T['text_dim']};
        font-size: 8pt;
    }}

    /* ── Sidebar ───────────────────────────────────────────────────── */
    QWidget#Sidebar {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #101821, stop:0.45 {T['bg_alt']}, stop:1 {T['bg']});
        border-right: 1px solid {T['border']};
    }}
    QPushButton#NavBtn {{
        background: transparent;
        color: {T['text_dim']};
        border: none;
        border-left: 3px solid transparent;
        border-radius: 8px;
        padding: 8px 12px;
        margin: 1px 8px;
        font-family: "Segoe UI";
        text-align: left;
        font-size: 9pt;
        letter-spacing: 1px;
        font-weight: bold;
    }}
    QPushButton#NavBtn:hover {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {T['card_hover']}, stop:1 {T['card']});
        color: {T['text_hot']};
    }}
    QPushButton#NavBtn:focus {{
        border: 1px solid #79edbd;
    }}
    QPushButton#NavBtn:checked {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #183a39, stop:1 #102324);
        color: {T['accent']};
        border-left: 3px solid {T['accent']};
    }}
    QLabel#SidebarSection {{
        color: #9eb4c9;
        font-size: 8pt;
        letter-spacing: 2px;
        padding: 14px 16px 4px 16px;
    }}

    /* ── Buttons (Glas-Pillen) ─────────────────────────────────────── */
    QPushButton {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {GLOSS_BTN_TOP}, stop:0.5 {GLOSS_BTN_MID}, stop:1 {GLOSS_BTN_LOW});
        color: {T['text']};
        border: 1px solid {T['border']};
        border-top: 1px solid {HAIRLINE_2};
        border-radius: 8px;
        padding: 6px 13px;
        font-size: 9pt;
        letter-spacing: 1px;
    }}
    QPushButton:hover {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #24313f, stop:1 #131b24);
        border: 1px solid {T['accent_dim']};
        border-top: 1px solid {HAIRLINE};
        color: {T['accent']};
    }}
    QPushButton:pressed {{
        background: {T['bg']};
        border-color: {T['accent']};
    }}
    QPushButton:focus {{ border: 1px solid {T['accent_dim']}; }}
    QPushButton:checked {{
        color: {T['accent']};
        border: 1px solid {T['accent_dim']};
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #1a2a25, stop:1 #0e1714);
    }}
    QPushButton:disabled {{
        color: {T['text_mute']};
        border-color: {T['border']};
        background: {T['bg_alt']};
    }}
    QPushButton#PrimaryBtn {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #8affc0, stop:0.35 {T['accent']}, stop:1 {T['accent_dim']});
        color: #04140a;
        border: 1px solid #9dffcd;
        border-top: 1px solid #e8fff4;
        border-radius: 8px;
        font-weight: bold;
    }}
    QPushButton#PrimaryBtn:hover {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #b5ffd6, stop:1 #46ffa0);
        border: 1px solid #d6ffee;
        color: #02120a;
    }}
    QPushButton#PrimaryBtn:pressed {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {T['accent_dim']}, stop:1 #0f5c32);
        color: #eafff3;
    }}
    QPushButton#PrimaryBtn:disabled {{
        background: {T['card']}; color: {T['text_mute']}; border-color: {T['border']};
    }}
    QPushButton#DangerBtn {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #2a1620, stop:1 #140b10);
        color: {T['err']};
        border: 1px solid #6a2634;
        border-top: 1px solid #8a3546;
        border-radius: 8px;
    }}
    QPushButton#DangerBtn:hover {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #ff5c78, stop:1 {T['err']});
        color: #ffffff;
        border: 1px solid #ff8fa2;
    }}
    QPushButton#GhostBtn {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {HAIRLINE_2}, stop:1 transparent);
        border: 1px solid {T['border']};
        border-radius: 8px;
    }}
    QPushButton#GhostBtn:hover {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #1e2935, stop:1 {T['card']});
        border: 1px solid {T['accent_dim']};
    }}

    /* ── Text inputs ───────────────────────────────────────────────── */
    QLineEdit, QPlainTextEdit, QTextEdit {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #06090d, stop:1 #0c1118);
        color: {T['text']};
        border: 1px solid {T['border']};
        border-top: 1px solid {T['bg']};
        border-radius: 7px;
        selection-background-color: {T['accent_dim']};
        selection-color: #04140a;
        padding: 5px 8px;
    }}
    QLineEdit:hover, QPlainTextEdit:hover, QTextEdit:hover {{
        border-color: {T['border_hot']};
    }}
    QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus {{
        border: 1px solid {T['accent_dim']};
        background: {T['bg_alt']};
    }}
    QLineEdit:disabled {{ color: {T['text_mute']}; }}

    /* ── Lists & trees ─────────────────────────────────────────────── */
    QListWidget, QTreeWidget, QTableWidget {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #06090d, stop:1 {T['bg_alt']});
        color: {T['text']};
        border: 1px solid {T['border']};
        border-radius: 9px;
        alternate-background-color: {T['bg_alt']};
        gridline-color: {T['border']};
    }}
    QListWidget::item, QTreeWidget::item {{
        padding: 4px;
        border-radius: 6px;
    }}
    QListWidget::item:hover, QTreeWidget::item:hover {{ background: {T['card']}; }}
    QListWidget::item:selected, QTreeWidget::item:selected {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {WASH}, stop:1 {HAIRLINE_2});
        color: {T['accent']};
    }}
    QTableWidget::item {{ padding: 3px 4px; }}
    QTableWidget::item:selected {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {WASH}, stop:1 {HAIRLINE_2});
        color: {T['accent']};
    }}
    QHeaderView::section {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #131c26, stop:1 {T['bg_alt']});
        color: {T['cyan']};
        border: 0;
        border-right: 1px solid {T['border']};
        border-bottom: 1px solid {T['border']};
        padding: 5px;
        font-weight: bold;
        letter-spacing: 1px;
    }}
    QTableCornerButton::section {{ background: {T['bg_alt']}; border: 0; }}

    /* ── Tabs (glossy pills) ───────────────────────────────────────── */
    QTabWidget::pane {{
        border: 1px solid {T['border']};
        border-top: 1px solid {HAIRLINE_2};
        border-radius: 12px;
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {T['panel']}, stop:1 {T['bg_alt']});
        top: -1px;
    }}
    QTabBar {{ qproperty-drawBase: 0; }}
    QTabBar::tab {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {GLASS_MID}, stop:1 {T['bg_alt']});
        color: {T['text_dim']};
        padding: 7px 15px;
        margin-right: 3px;
        border: 1px solid {T['border']};
        border-top: 1px solid {HAIRLINE_2};
        border-bottom: none;
        border-top-left-radius: 9px;
        border-top-right-radius: 9px;
        font-size: 9pt;
        letter-spacing: 1.2px;
    }}
    QTabBar::tab:hover:!selected {{
        color: {T['text_hot']};
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #1d2733, stop:1 {T['card']});
    }}
    QTabBar::tab:selected {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #1c2b2b, stop:0.6 {T['panel']}, stop:1 {T['bg_alt']});
        color: {T['accent']};
        border-color: {T['border_hot']};
        border-top: 1px solid {T['accent_dim']};
        border-bottom: 2px solid {T['accent']};
    }}
    QTabWidget#AnalysisTabs QTabBar::tab {{ padding: 6px 9px; letter-spacing: 0.4px; }}

    /* ── Progress ──────────────────────────────────────────────────── */
    QProgressBar {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #06090d, stop:1 {T['bg_alt']});
        border: 1px solid {T['border']};
        border-radius: 6px;
        text-align: center;
        color: {T['text']};
        height: 12px;
        font-size: 8pt;
    }}
    QProgressBar::chunk {{
        border-radius: 5px;
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #8affc0, stop:0.4 {T['accent']}, stop:1 {T['accent_dim']});
    }}

    /* ── Scrollbars ────────────────────────────────────────────────── */
    QScrollBar:vertical, QScrollBar:horizontal {{
        background: transparent; border: none; width: 10px; height: 10px; margin: 0;
    }}
    QScrollBar::handle:vertical, QScrollBar::handle:horizontal {{
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 #2a3b4f, stop:1 #1c2a38);
        border-radius: 5px; min-height: 24px; min-width: 24px;
    }}
    QScrollBar::handle:hover {{
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 {T['accent_dim']}, stop:1 #2a8fa8);
    }}
    QScrollBar::add-line, QScrollBar::sub-line {{ background: none; border: none; height: 0; width: 0; }}
    QScrollBar::add-page, QScrollBar::sub-page {{ background: none; }}

    /* ── Labels ────────────────────────────────────────────────────── */
    QLabel#Mono {{ font-family: "{FONT_MONO}", monospace; color: {T['text']}; }}
    QLabel#Dim  {{ color: {T['text_dim']}; }}
    QLabel#Cyan {{ color: {T['cyan']}; }}
    QLabel#Accent {{ color: {T['accent']}; }}
    QLabel#SectionHeader {{
        color: {T['cyan']};
        font-size: 8pt;
        font-weight: bold;
        letter-spacing: 2px;
        padding: 6px 2px 5px 2px;
        border-bottom: 1px solid {T['border']};
    }}

    /* ── Combo / spin ──────────────────────────────────────────────── */
    QComboBox {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {GLOSS_BTN_TOP}, stop:1 {GLOSS_BTN_LOW});
        color: {T['text']};
        border: 1px solid {T['border']};
        border-top: 1px solid {HAIRLINE_2};
        border-radius: 7px;
        padding: 4px 8px;
    }}
    QComboBox:hover {{ border-color: {T['accent_dim']}; }}
    QComboBox::drop-down {{ border: none; width: 18px; }}
    QComboBox QAbstractItemView {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {T['panel']}, stop:1 {T['bg_alt']});
        color: {T['text']};
        border: 1px solid {T['accent_dim']};
        border-radius: 8px;
        selection-background-color: {WASH};
        selection-color: {T['accent']};
        padding: 2px;
    }}
    QSpinBox {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {GLOSS_BTN_TOP}, stop:1 {GLOSS_BTN_LOW});
        border: 1px solid {T['border']};
        border-radius: 7px; padding: 3px 6px;
    }}
    QSpinBox:focus {{ border-color: {T['accent_dim']}; }}
    QSpinBox::up-button, QSpinBox::down-button {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {T['card_hover']}, stop:1 {T['bg_alt']});
        border: 1px solid {T['border']};
        border-radius: 3px; width: 14px;
    }}
    QSpinBox::up-button:hover, QSpinBox::down-button:hover {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #26333f, stop:1 {T['card_hover']});
        border-color: {T['accent_dim']};
    }}

    /* ── Checkbox / radio ──────────────────────────────────────────── */
    QCheckBox, QRadioButton {{ color: {T['text_dim']}; spacing: 7px; font-size: 9pt; }}
    QCheckBox:hover, QRadioButton:hover {{ color: {T['text_hot']}; }}
    QCheckBox::indicator, QRadioButton::indicator {{
        width: 13px; height: 13px;
        border: 1px solid {T['border_hot']};
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #06090d, stop:1 {T['bg_alt']});
        border-radius: 4px;
    }}
    QRadioButton::indicator {{ border-radius: 7px; }}
    QCheckBox::indicator:checked, QRadioButton::indicator:checked {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #9dffcd, stop:1 {T['accent']});
        border: 1px solid #d6ffee;
    }}
    QCheckBox::indicator:hover, QRadioButton::indicator:hover {{ border-color: {T['accent']}; }}

    /* ── Menus ─────────────────────────────────────────────────────── */
    QMenu {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 #171f2a, stop:1 {T['panel']});
        border: 1px solid {T['border_hot']};
        border-top: 1px solid {HAIRLINE};
        border-radius: 10px;
        padding: 5px;
    }}
    QMenu::item {{ padding: 6px 22px 6px 14px; border-radius: 6px; }}
    QMenu::item:selected {{
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 {WASH}, stop:1 {HAIRLINE_2});
        color: {T['accent']};
    }}
    QMenu::separator {{ height: 1px; background: {T['border']}; margin: 4px 6px; }}

    /* ── Splitter / scroll area ────────────────────────────────────── */
    QSplitter::handle {{ background: {T['border']}; }}
    QSplitter::handle:hover {{ background: {T['accent_dim']}; }}
    QScrollArea {{ border: none; background: transparent; }}
    QScrollArea > QWidget > QWidget {{ background: transparent; }}

    /* ── Status bar ────────────────────────────────────────────────── */
    QWidget#StatusBar {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {T['bg']}, stop:1 {T['bg_alt']});
        border-top: 1px solid {T['border']};
        border-bottom: 1px solid {HAIRLINE_2};
    }}
    QLabel#StatusText {{ color: {T['text_dim']}; font-size: 8pt; letter-spacing: 1px; }}
    QLabel#StatusOK   {{ color: {T['ok']};   font-size: 8pt; font-weight: bold; }}
    QLabel#StatusERR  {{ color: {T['err']};  font-size: 8pt; font-weight: bold; }}
    """
