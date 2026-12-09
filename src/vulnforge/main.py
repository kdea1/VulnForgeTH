"""Punto de entrada de VulnForgeTH."""
from __future__ import annotations

import sys

from PySide6.QtCore import QTimer
from PySide6.QtWidgets import QApplication

from vulnforge.ui.icons import app_icon
from vulnforge.ui.main_window import MainWindow
from vulnforge.ui.theme import DARK_STYLESHEET
from vulnforge.utils.logging_config import configure_logging


def main() -> int:
    configure_logging()
    app = QApplication(sys.argv)
    app.setApplicationName("VulnForgeTH")
    app.setWindowIcon(app_icon())
    app.setStyleSheet(DARK_STYLESHEET)
    window = MainWindow()
    window.show()
    # Despues de mostrar la ventana, para que el asistente aparezca encima.
    QTimer.singleShot(300, window.maybe_show_first_run_wizard)
    return app.exec()


if __name__ == "__main__":
    sys.exit(main())
