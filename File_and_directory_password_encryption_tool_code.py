import os
import sys

from PyQt5.QtCore import Qt, QThread, pyqtSignal
from PyQt5.QtGui import QFont
from PyQt5.QtWidgets import (
    QApplication, QFileDialog, QFrame, QHBoxLayout, QLabel, QLineEdit,
    QMainWindow, QMessageBox, QPlainTextEdit, QProgressBar, QPushButton, QVBoxLayout, QWidget,
)

import crypto
from _version import __version__
STYLE = """
* { font-family: 'Segoe UI', Arial; font-size: 10pt; color: #e6e9ef; }
QMainWindow, #root { background: #151922; }
#card { background: #1e2430; border: 1px solid #2b3345; border-radius: 12px; }
#title { font-size: 20pt; font-weight: 600; color: #ffffff; }
#subtitle { color: #8b95a9; }
#hint { color: #8b95a9; font-size: 9pt; }
#drop { background: #181d27; border: 2px dashed #3a4560; border-radius: 10px; }
#drop[active="true"] { border-color: #4f8cff; background: #1a2336; }
QLineEdit { background: #151922; border: 1px solid #2b3345; border-radius: 8px; padding: 8px 10px; }
QLineEdit:focus { border-color: #4f8cff; }
QPushButton { background: #2b3345; border: none; border-radius: 8px; padding: 9px 16px; }
QPushButton:hover { background: #36405a; }
QPushButton:disabled { background: #232a3a; color: #5c667d; }
#enc { background: #2f9e6b; font-weight: 600; }
#enc:hover { background: #38b87c; }
#dec { background: #4f8cff; font-weight: 600; }
#dec:hover { background: #6a9eff; }
#enc:disabled, #dec:disabled { background: #232a3a; }
#cancel { background: #5a2a33; }
#cancel:hover { background: #7a3441; }
#eye { padding: 8px 12px; }
QProgressBar { background: #151922; border: 1px solid #2b3345; border-radius: 8px;
               height: 16px; text-align: center; color: #e6e9ef; }
QProgressBar::chunk { background: #4f8cff; border-radius: 7px; }
#status { color: #8b95a9; }
QPlainTextEdit { background: #151922; border: 1px solid #2b3345; border-radius: 8px;
                 padding: 6px; font-family: Consolas, monospace; font-size: 9pt; }
QScrollBar:vertical { background: #151922; width: 10px; margin: 0; }
QScrollBar::handle:vertical { background: #3a4560; border-radius: 5px; min-height: 24px; }
QScrollBar::handle:vertical:hover { background: #4f8cff; }
QScrollBar::add-line:vertical, QScrollBar::sub-line:vertical { height: 0; }
QMessageBox, QDialog, QFileDialog { background: #1e2430; }
QMessageBox QLabel { background: transparent; color: #e6e9ef; }
QMessageBox QPushButton { min-width: 80px; }
"""


class DropFrame(QFrame):
    dropped = pyqtSignal(str)
    clicked = pyqtSignal()

    def __init__(self):
        super().__init__()
        self.setObjectName("drop")
        self.setAcceptDrops(True)
        self.setCursor(Qt.PointingHandCursor)
        self.setMinimumHeight(90)
        lay = QVBoxLayout(self)
        self.icon = QLabel("📁")
        self.icon.setAlignment(Qt.AlignCenter)
        self.icon.setFont(QFont("Segoe UI Emoji", 22))
        self.text = QLabel("Drop a folder here or click to browse")
        self.text.setAlignment(Qt.AlignCenter)
        lay.addWidget(self.icon)
        lay.addWidget(self.text)

    def set_path(self, path):
        self.text.setText(path)
        self.icon.setText("✅")

    def _active(self, on):
        self.setProperty("active", on)
        self.style().unpolish(self)
        self.style().polish(self)

    def mousePressEvent(self, e):
        self.clicked.emit()

    def dragEnterEvent(self, e):
        if e.mimeData().hasUrls():
            e.acceptProposedAction()
            self._active(True)

    def dragLeaveEvent(self, e):
        self._active(False)

    def dropEvent(self, e):
        self._active(False)
        for url in e.mimeData().urls():
            p = url.toLocalFile()
            if os.path.isdir(p):
                self.dropped.emit(p)
                break


class Worker(QThread):
    progress = pyqtSignal(int)
    finished_ok = pyqtSignal(int, list)
    file_done = pyqtSignal(str, str)

    def __init__(self, files, password, decrypt):
        super().__init__()
        self.files, self.password, self.decrypt = files, password, decrypt
        self._cancel = False

    def log_file(self, path, err):
        rel = os.path.relpath(path, self.directory) if self.directory else path
        self.log.appendPlainText(f"✔ {rel}" if not err else f"✘ {rel}  —  {err}")

    def cancel(self):
        self._cancel = True

    def run(self):
        ok, errors = crypto.process(
            self.files, self.password, self.decrypt,
            on_progress=lambda d, t: self.progress.emit(int(d * 100 / t)),
            is_cancelled=lambda: self._cancel,
            on_file=lambda p, e: self.file_done.emit(p, e or ""),
        )
        self.finished_ok.emit(ok, errors)


class EncryptionApp(QMainWindow):
    def __init__(self):
        super().__init__()
        self.worker = None
        self.directory = ""
        self.setWindowTitle(f"FolderVault v{__version__}")
        self.setMinimumSize(560, 640)
        self.resize(680, 780)

        root = QWidget()
        root.setObjectName("root")
        self.setCentralWidget(root)
        outer = QVBoxLayout(root)
        outer.setContentsMargins(24, 20, 24, 20)
        outer.setSpacing(14)

        title = QLabel("🔐 FolderVault")
        title.setObjectName("title")
        sub = QLabel("Protect your folders with AES-256 encryption")
        sub.setObjectName("subtitle")
        outer.addWidget(title)
        outer.addWidget(sub)

        card = QFrame()
        card.setObjectName("card")
        lay = QVBoxLayout(card)
        lay.setContentsMargins(18, 18, 18, 18)
        lay.setSpacing(10)
        outer.addWidget(card, 1)

        self.drop = DropFrame()
        self.drop.clicked.connect(self.browse_directory)
        self.drop.dropped.connect(self.set_directory)
        lay.addWidget(self.drop)

        row = QHBoxLayout()
        self.password_lineedit = QLineEdit()
        self.password_lineedit.setPlaceholderText("Password")
        self.password_lineedit.setEchoMode(QLineEdit.Password)
        row.addWidget(self.password_lineedit)
        self.eye = QPushButton("👁")
        self.eye.setObjectName("eye")
        self.eye.setCheckable(True)
        self.eye.setToolTip("Show / hide password")
        self.eye.toggled.connect(self.toggle_password_visibility)
        row.addWidget(self.eye)
        lay.addLayout(row)

        self.confirm_lineedit = QLineEdit()
        self.confirm_lineedit.setPlaceholderText("Confirm password (when encrypting)")
        self.confirm_lineedit.setEchoMode(QLineEdit.Password)
        lay.addWidget(self.confirm_lineedit)

        btns = QHBoxLayout()
        self.encrypt_button = QPushButton("🔒  Encrypt")
        self.encrypt_button.setObjectName("enc")
        self.encrypt_button.clicked.connect(lambda: self.start(False))
        self.decrypt_button = QPushButton("🔓  Decrypt")
        self.decrypt_button.setObjectName("dec")
        self.decrypt_button.clicked.connect(lambda: self.start(True))
        btns.addWidget(self.encrypt_button)
        btns.addWidget(self.decrypt_button)
        lay.addLayout(btns)

        self.progress_bar = QProgressBar()
        lay.addWidget(self.progress_bar)

        bottom = QHBoxLayout()
        self.status = QLabel("Ready")
        self.status.setObjectName("status")
        bottom.addWidget(self.status, 1)
        self.cancel_button = QPushButton("Cancel")
        self.cancel_button.setObjectName("cancel")
        self.cancel_button.setEnabled(False)
        self.cancel_button.clicked.connect(self.cancel)
        bottom.addWidget(self.cancel_button)
        lay.addLayout(bottom)

        self.log = QPlainTextEdit()
        self.log.setReadOnly(True)
        self.log.setMaximumBlockCount(5000)
        self.log.setPlaceholderText("Processed files will appear here…")
        self.log.setMinimumHeight(140)
        lay.addWidget(self.log, 1)

        hint = QLabel("⚠ No password recovery. Forget it and your data is gone.")
        hint.setObjectName("hint")
        outer.addWidget(hint)
        self.setStyleSheet(STYLE)

    def toggle_password_visibility(self, checked):
        mode = QLineEdit.Normal if checked else QLineEdit.Password
        self.password_lineedit.setEchoMode(mode)
        self.confirm_lineedit.setEchoMode(mode)

    def set_directory(self, path):
        self.directory = path
        self.drop.set_path(path)
        self.status.setText("Ready")

    def browse_directory(self):
        d = QFileDialog.getExistingDirectory(self, "Select Directory", self.directory)
        if d:
            self.set_directory(d)

    def set_busy(self, busy):
        self.encrypt_button.setEnabled(not busy)
        self.decrypt_button.setEnabled(not busy)
        self.cancel_button.setEnabled(busy)

    def start(self, decrypt):
        password = self.password_lineedit.text()
        if not os.path.isdir(self.directory):
            return QMessageBox.warning(self, "Error", "Please select a valid folder.")
        if not password:
            return QMessageBox.warning(self, "Error", "Please enter a password.")
        if not decrypt and password != self.confirm_lineedit.text():
            return QMessageBox.warning(self, "Error", "Passwords do not match.")
        files = crypto.list_files(self.directory, decrypt)
        if not files:
            return QMessageBox.information(self, "Nothing to do", "No matching files found.")
        if not decrypt and QMessageBox.question(
            self, "Confirm",
            f"Encrypt {len(files)} file(s)? Originals will be deleted.\n"
            "If you forget the password the data cannot be recovered.",
        ) != QMessageBox.Yes:
            return
        self.progress_bar.setValue(0)
        self.status.setText(f"{'Decrypting' if decrypt else 'Encrypting'} {len(files)} file(s)…")
        self.set_busy(True)
        self.worker = Worker(files, password, decrypt)
        self.worker.progress.connect(self.progress_bar.setValue)
        self.worker.finished_ok.connect(self.done)
        self.worker.file_done.connect(self.log_file)
        self.log.clear()
        self.worker.start()

    def log_file(self, path, err):
        rel = os.path.relpath(path, self.directory) if self.directory else path
        self.log.appendPlainText(f"✔ {rel}" if not err else f"✘ {rel}  —  {err}")

    def cancel(self):
        if self.worker:
            self.worker.cancel()
            self.status.setText("Cancelling…")

    def done(self, ok, errors):
        self.set_busy(False)
        msg = f"{ok} file(s) processed successfully."
        self.status.setText(msg if not errors else f"{ok} succeeded, {len(errors)} failed")
        if errors:
            msg += f"\n{len(errors)} failed:\n" + "\n".join(
                f"{os.path.basename(p)}: {e}" for p, e in errors[:10]
            )
            if len(errors) > 10:
                msg += "\n..."
            QMessageBox.warning(self, "Finished with errors", msg)
        else:
            QMessageBox.information(self, "Done", msg)

    def closeEvent(self, event):
        if self.worker and self.worker.isRunning():
            self.worker.cancel()
            self.worker.wait()
        event.accept()


if __name__ == "__main__":
    app = QApplication(sys.argv)
    app.setStyle("Fusion")
    window = EncryptionApp()
    window.show()
    sys.exit(app.exec_())
