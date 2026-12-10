"""
╔══════════════════════════════════════════════════════════════╗
║        SHARED QT STYLESHEETS — CIA / PALANTIR AESTHETIC      ║
║  One design system for every view: radius 6 · 1 px borders   ║
║  · accent rails · phosphor glow · dense mono typography      ║
╚══════════════════════════════════════════════════════════════╝
"""
from config.settings import T, FONT_MONO, FONT_MONO_ALT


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
        background: {T['card']};
        color: {T['text_hot']};
        border: 1px solid {T['accent_dim']};
        border-radius: 4px;
        padding: 5px 8px;
        font-size: 8pt;
    }}

    QDialog, QMessageBox {{
        background: {T['bg_alt']};
    }}

    /* ── Custom title bar ──────────────────────────────────────────── */
    QWidget#TitleBar {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {T['bg_alt']}, stop:1 {T['bg']});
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
        background: transparent;
        color: {T['text_dim']};
        border: none;
        border-radius: 4px;
        min-width: 38px;
        min-height: 26px;
        font-size: 13pt;
    }}
    QPushButton#WinBtn:hover {{ background: {T['card_hover']}; color: {T['text_hot']}; }}
    QPushButton#WinBtnClose:hover {{ background: {T['err']}; color: #ffffff; }}

    /* ── Panels & Cards ────────────────────────────────────────────── */
    QFrame#Panel {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {T['panel']}, stop:1 {T['bg_alt']});
        border: 1px solid {T['border']};
        border-radius: 6px;
    }}
    QFrame#Card {{
        background: {T['card']};
        border: 1px solid {T['border']};
        border-radius: 6px;
    }}
    QFrame#Card:hover {{
        background: {T['card_hover']};
        border: 1px solid {T['border_hot']};
    }}
    QFrame#CardHot {{
        background: {T['card']};
        border: 1px solid {T['accent_dim']};
        border-radius: 6px;
    }}
    QFrame#Divider {{
        background: {T['border']};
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
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 {T['bg_alt']}, stop:1 {T['bg']});
        border-right: 1px solid {T['border']};
    }}
    QPushButton#NavBtn {{
        background: transparent;
        color: {T['text_dim']};
        border: none;
        border-left: 3px solid transparent;
        border-radius: 0px;
        padding: 8px 16px;
        text-align: left;
        font-size: 9pt;
        letter-spacing: 1.6px;
        font-weight: bold;
    }}
    QPushButton#NavBtn:hover {{
        background: {T['card']};
        color: {T['text_hot']};
    }}
    QPushButton#NavBtn:checked {{
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 {T['card_hover']}, stop:1 {T['bg_alt']});
        color: {T['accent']};
        border-left: 3px solid {T['accent']};
    }}
    QLabel#SidebarSection {{
        color: {T['text_mute']};
        font-size: 8pt;
        letter-spacing: 2px;
        padding: 14px 16px 4px 16px;
    }}

    /* ── Buttons ───────────────────────────────────────────────────── */
    QPushButton {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {T['card']}, stop:1 {T['bg_alt']});
        color: {T['text']};
        border: 1px solid {T['border']};
        border-radius: 4px;
        padding: 6px 13px;
        font-size: 9pt;
        letter-spacing: 1px;
    }}
    QPushButton:hover {{
        background: {T['card_hover']};
        border-color: {T['accent_dim']};
        color: {T['accent']};
    }}
    QPushButton:pressed {{ background: {T['bg']}; border-color: {T['accent']}; }}
    QPushButton:checked {{ color: {T['accent']}; border-color: {T['accent_dim']}; }}
    QPushButton:disabled {{ color: {T['text_mute']}; border-color: {T['border']}; background: {T['bg_alt']}; }}
    QPushButton#PrimaryBtn {{
        background: qlineargradient(x1:0, y1:0, x2:0, y2:1,
                    stop:0 {T['accent']}, stop:1 {T['accent_dim']});
        color: #04140a;
        border: 1px solid {T['accent']};
        font-weight: bold;
    }}
    QPushButton#PrimaryBtn:hover {{
        background: {T['accent']};
        color: #04140a;
    }}
    QPushButton#PrimaryBtn:disabled {{
        background: {T['card']}; color: {T['text_mute']}; border-color: {T['border']};
    }}
    QPushButton#DangerBtn {{
        background: transparent;
        color: {T['err']};
        border: 1px solid {T['err']};
    }}
    QPushButton#DangerBtn:hover {{ background: {T['err']}; color: #ffffff; }}
    QPushButton#GhostBtn {{
        background: transparent;
        border: 1px solid {T['border']};
    }}

    /* ── Text inputs ───────────────────────────────────────────────── */
    QLineEdit, QPlainTextEdit, QTextEdit {{
        background: {T['bg']};
        color: {T['text']};
        border: 1px solid {T['border']};
        border-radius: 5px;
        selection-background-color: {T['accent_dim']};
        selection-color: #04140a;
        padding: 5px 8px;
    }}
    QLineEdit:focus, QPlainTextEdit:focus, QTextEdit:focus {{
        border-color: {T['accent_dim']};
        background: {T['bg_alt']};
    }}
    QLineEdit:disabled {{ color: {T['text_mute']}; }}

    /* ── Lists & trees ─────────────────────────────────────────────── */
    QListWidget, QTreeWidget, QTableWidget {{
        background: {T['bg']};
        color: {T['text']};
        border: 1px solid {T['border']};
        border-radius: 5px;
        alternate-background-color: {T['bg_alt']};
        gridline-color: {T['border']};
    }}
    QListWidget::item, QTreeWidget::item {{ padding: 4px; border-radius: 3px; }}
    QListWidget::item:hover, QTreeWidget::item:hover {{ background: {T['card']}; }}
    QListWidget::item:selected, QTreeWidget::item:selected {{
        background: {T['card_hover']};
        color: {T['accent']};
    }}
    QTableWidget::item {{ padding: 3px 4px; }}
    QTableWidget::item:selected {{ background: {T['card_hover']}; color: {T['accent']}; }}
    QHeaderView::section {{
        background: {T['bg_alt']};
        color: {T['cyan']};
        border: 0;
        border-right: 1px solid {T['border']};
        border-bottom: 1px solid {T['border']};
        padding: 5px;
        font-weight: bold;
        letter-spacing: 1px;
    }}
    QTableCornerButton::section {{ background: {T['bg_alt']}; border: 0; }}

    /* ── Tabs ──────────────────────────────────────────────────────── */
    QTabWidget::pane {{
        border: 1px solid {T['border']};
        border-radius: 6px;
        background: {T['panel']};
        top: -1px;
    }}
    QTabBar {{ qproperty-drawBase: 0; }}
    QTabBar::tab {{
        background: {T['bg_alt']};
        color: {T['text_dim']};
        padding: 7px 15px;
        margin-right: 2px;
        border: 1px solid {T['border']};
        border-bottom: none;
        border-top-left-radius: 5px;
        border-top-right-radius: 5px;
        font-size: 9pt;
        letter-spacing: 1.2px;
    }}
    QTabBar::tab:selected {{
        background: {T['panel']};
        color: {T['accent']};
        border-color: {T['border_hot']};
        border-bottom: 2px solid {T['accent']};
    }}
    QTabBar::tab:hover:!selected {{ color: {T['text_hot']}; background: {T['card']}; }}
    QTabWidget#AnalysisTabs QTabBar::tab {{ padding: 6px 9px; letter-spacing: 0.4px; }}

    /* ── Progress ──────────────────────────────────────────────────── */
    QProgressBar {{
        background: {T['bg']};
        border: 1px solid {T['border']};
        border-radius: 4px;
        text-align: center;
        color: {T['text']};
        height: 12px;
        font-size: 8pt;
    }}
    QProgressBar::chunk {{
        border-radius: 3px;
        background: qlineargradient(x1:0, y1:0, x2:1, y2:0,
                    stop:0 {T['accent_dim']}, stop:1 {T['accent']});
    }}

    /* ── Scrollbars ────────────────────────────────────────────────── */
    QScrollBar:vertical, QScrollBar:horizontal {{
        background: transparent; border: none; width: 9px; height: 9px; margin: 0;
    }}
    QScrollBar::handle:vertical, QScrollBar::handle:horizontal {{
        background: {T['border_hot']}; border-radius: 4px; min-height: 24px; min-width: 24px;
    }}
    QScrollBar::handle:hover {{ background: {T['accent_dim']}; }}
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
        background: {T['card']}; color: {T['text']};
        border: 1px solid {T['border']}; border-radius: 4px;
        padding: 4px 8px;
    }}
    QComboBox:hover {{ border-color: {T['accent_dim']}; }}
    QComboBox::drop-down {{ border: none; width: 18px; }}
    QComboBox QAbstractItemView {{
        background: {T['panel']}; color: {T['text']};
        border: 1px solid {T['accent_dim']}; border-radius: 4px;
        selection-background-color: {T['card_hover']};
        selection-color: {T['accent']};
        padding: 2px;
    }}
    QSpinBox {{
        background: {T['card']}; border: 1px solid {T['border']};
        border-radius: 4px; padding: 3px 6px;
    }}
    QSpinBox:focus {{ border-color: {T['accent_dim']}; }}
    QSpinBox::up-button, QSpinBox::down-button {{
        background: {T['bg_alt']}; border: 1px solid {T['border']};
        border-radius: 2px; width: 14px;
    }}
    QSpinBox::up-button:hover, QSpinBox::down-button:hover {{
        background: {T['card_hover']}; border-color: {T['accent_dim']};
    }}

    /* ── Checkbox / radio ──────────────────────────────────────────── */
    QCheckBox, QRadioButton {{ color: {T['text_dim']}; spacing: 7px; font-size: 9pt; }}
    QCheckBox:hover, QRadioButton:hover {{ color: {T['text_hot']}; }}
    QCheckBox::indicator, QRadioButton::indicator {{
        width: 13px; height: 13px;
        border: 1px solid {T['border_hot']};
        background: {T['bg']};
        border-radius: 3px;
    }}
    QRadioButton::indicator {{ border-radius: 7px; }}
    QCheckBox::indicator:checked, QRadioButton::indicator:checked {{
        background: {T['accent']};
        border: 1px solid {T['accent']};
    }}
    QCheckBox::indicator:hover, QRadioButton::indicator:hover {{ border-color: {T['accent']}; }}

    /* ── Menus ─────────────────────────────────────────────────────── */
    QMenu {{
        background: {T['panel']};
        border: 1px solid {T['border_hot']};
        border-radius: 5px;
        padding: 4px;
    }}
    QMenu::item {{ padding: 6px 22px 6px 14px; border-radius: 3px; }}
    QMenu::item:selected {{ background: {T['card_hover']}; color: {T['accent']}; }}
    QMenu::separator {{ height: 1px; background: {T['border']}; margin: 4px 6px; }}

    /* ── Splitter / scroll area ────────────────────────────────────── */
    QSplitter::handle {{ background: {T['border']}; }}
    QSplitter::handle:hover {{ background: {T['accent_dim']}; }}
    QScrollArea {{ border: none; background: transparent; }}
    QScrollArea > QWidget > QWidget {{ background: transparent; }}

    /* ── Status bar ────────────────────────────────────────────────── */
    QWidget#StatusBar {{
        background: {T['bg_alt']};
        border-top: 1px solid {T['border']};
    }}
    QLabel#StatusText {{ color: {T['text_dim']}; font-size: 8pt; letter-spacing: 1px; }}
    QLabel#StatusOK   {{ color: {T['ok']};   font-size: 8pt; font-weight: bold; }}
    QLabel#StatusERR  {{ color: {T['err']};  font-size: 8pt; font-weight: bold; }}
    """
