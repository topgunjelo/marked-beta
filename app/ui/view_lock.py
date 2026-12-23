"""Optional Windows-backed viewing protection. No credentials or reusable grants."""

from __future__ import annotations

from PySide6.QtCore import QEvent, QObject, Qt, QTimer, Signal
from PySide6.QtGui import QShortcut
from PySide6.QtWidgets import QApplication, QDialog, QStackedWidget, QToolTip, QVBoxLayout, QWidget
from shiboken6 import isValid

from app.forensics.collectors import session_observer
from app.services import windows_verification
from app.services.windows_verification import Verification
from app.ui.components.widgets import button, label, panel
from app.ui.context import AppContext

IDLE_MINUTES = 5
_INPUT = {
    QEvent.Type.KeyPress, QEvent.Type.MouseButtonPress, QEvent.Type.MouseMove,
    QEvent.Type.Wheel, QEvent.Type.TouchBegin, QEvent.Type.TouchUpdate,
}


def is_locked(ctx: AppContext) -> bool:
    """Also guard consumers created before the main window is ready."""
    guard = getattr(ctx, "view_lock", None)
    return guard.locked if guard else bool(ctx.prefs.get("view_lock_enabled"))


def _verify(ctx, owner, message):
    # Share the in-flight guard with destructive approvals, never their decision or backup details.
    if ctx._verifying:
        return Verification.BUSY
    ctx._verifying = True
    try:
        return windows_verification.verify(int(owner.window().winId()), message)
    finally:
        ctx._verifying = False


def owner_agrees(ctx: AppContext, widget: QWidget, message: str) -> bool:
    """With the viewing lock on, a setting that ends Marked's own records needs the owner too."""
    if not ctx.prefs.get("view_lock_enabled"):
        return True
    guard = getattr(ctx, "view_lock", None)
    generation = guard.generation if guard else 0
    result = _verify(ctx, widget, message)
    if result is Verification.VERIFIED and not (guard and (guard.locked or guard.generation != generation)):
        return True
    ctx.status_message.emit("The session changed. Try again." if result is Verification.VERIFIED else result.value)
    return False


def settings_panel(ctx: AppContext) -> QWidget:
    frame, layout = panel()
    layout.addWidget(label("Viewing lock", "section"))
    layout.addWidget(label(
        f"Ask Windows to verify you when Marked opens, returns from the tray or a Windows session changes, "
        f"and after {IDLE_MINUTES} minutes without activity in Marked. "
        "It also asks before Marked can be quit, and writes down each time somebody tried without you. "
        "Task Manager can still end Marked, and then the gap is shown to you. "
        "Your local database and exported files stay unencrypted.",
        "secondary", wrap=True))
    frame.toggle = button("")
    layout.addWidget(frame.toggle, 0, Qt.AlignmentFlag.AlignLeft)
    notice = label("", "body", wrap=True)
    layout.addWidget(notice)

    def update(message=""):
        enabled = ctx.prefs.get("view_lock_enabled")
        frame.toggle.setText("Turn off viewing lock" if enabled else "Turn on viewing lock")
        notice.setText(message)
        notice.setVisible(bool(message))

    def toggle():
        if is_locked(ctx):
            return
        guard = getattr(ctx, "view_lock", None)
        generation = guard.generation if guard else 0
        enable = not ctx.prefs.get("view_lock_enabled")
        frame.toggle.setEnabled(False)
        try:
            result = _verify(ctx, frame, frame.toggle.text() + " for Marked?")
        finally:
            frame.toggle.setEnabled(True)
        if result is not Verification.VERIFIED:
            update(result.value)
        elif guard and (guard.generation != generation or guard.locked):
            update("Marked locked during verification. Try again.")
        else:
            ctx.prefs.set("view_lock_enabled", enable)
            update()

    frame.toggle.clicked.connect(toggle)
    update()
    return frame


class ViewLock(QObject):
    unlocked = Signal()

    def __init__(self, window, workspace):
        super().__init__(window)
        self.window = window
        self.ctx = window.ctx
        self.ctx.view_lock = self
        self.enabled = False
        self.locked = False
        self.generation = 0
        self.dialogs = {}
        self.timer = QTimer(self, singleShot=True, interval=IDLE_MINUTES * 60_000)
        self.timer.timeout.connect(self.lock)
        self.stack = QStackedWidget()
        window.setCentralWidget(self.stack)
        self.workspace = workspace
        self.stack.addWidget(workspace)
        self.cover = self._cover(self.stack)
        self.unlock_button = self.cover.unlock_button
        self.quit_button = self.cover.quit_button
        self.stack.addWidget(self.cover)
        self.configure(startup=True)

    def _cover(self, parent):
        cover = QWidget(parent)
        cover.setObjectName("Root")
        cover.setAttribute(Qt.WidgetAttribute.WA_StyledBackground)
        layout = QVBoxLayout(cover)
        layout.addStretch()
        center = Qt.AlignmentFlag.AlignHCenter
        layout.addWidget(label("Marked is locked", "section"), 0, center)
        cover.notice = label("Verify your identity to continue.", "secondary", wrap=True)
        cover.notice.setFixedWidth(420)  # a longer reason takes a second line instead of being cut
        cover.notice.setAlignment(center)
        layout.addWidget(cover.notice, 0, center)
        layout.addSpacing(8)
        cover.unlock_button = button("Unlock with Windows", primary=True)
        cover.unlock_button.clicked.connect(lambda: self.unlock(cover))
        layout.addWidget(cover.unlock_button, 0, center)
        cover.quit_button = button("Quit Marked")
        cover.quit_button.clicked.connect(self.window.quit)
        layout.addWidget(cover.quit_button, 0, center)
        layout.addStretch()
        return cover

    def configure(self, *, startup=False):
        enabled = bool(self.ctx.prefs.get("view_lock_enabled"))
        if enabled == self.enabled:
            return
        if not enabled:
            self.stop()
            return
        self.enabled = True
        # A native file picker runs outside Qt's widget hierarchy and can expose paths.
        self.native_disabled = QApplication.testAttribute(Qt.ApplicationAttribute.AA_DontUseNativeDialogs)
        QApplication.setAttribute(Qt.ApplicationAttribute.AA_DontUseNativeDialogs, True)
        QApplication.instance().installEventFilter(self)
        if startup:
            self.lock()
        else:
            self.timer.start()

    def stop(self):
        if self.enabled:
            self.enabled = False
            self.generation += 1
            self.timer.stop()
            QApplication.instance().removeEventFilter(self)
            QApplication.setAttribute(Qt.ApplicationAttribute.AA_DontUseNativeDialogs, self.native_disabled)

    def _conceal(self, widget):
        if widget is self.window or widget is getattr(self.window, "_tray_menu", None):
            return
        if widget.windowType() in (Qt.WindowType.Popup, Qt.WindowType.ToolTip):
            widget.hide()
        elif (isinstance(widget, QDialog) or self.window.isAncestorOf(widget)) and widget not in self.dialogs:
            # Hiding the dialog ends exec() and destroys the caller's draft. Replace its contents
            # in place, including its Windows title, and keep the modal's own controls reachable.
            children = [c for c in widget.children() if isinstance(c, QWidget)
                        and not c.isWindow() and not c.isHidden()]
            cover = self._cover(widget)
            self.dialogs[widget] = (cover, widget.windowTitle(), widget.minimumSize(), widget.size(), children)
            widget.setWindowTitle("Marked is locked")
            for child in children:
                child.hide()
            widget.setMinimumSize(widget.minimumSize().expandedTo(cover.minimumSizeHint()).expandedTo(
                self.cover.minimumSizeHint()))
            cover.setGeometry(widget.rect())
            cover.show()
            cover.raise_()
            cover.unlock_button.setFocus()

    def eventFilter(self, obj, event):  # noqa: N802
        kind = event.type()
        if self.locked:
            if kind == QEvent.Type.Show and isinstance(obj, QWidget) and obj.isWindow():
                self._conceal(obj)
            elif kind == QEvent.Type.Resize and obj in self.dialogs:
                self.dialogs[obj][0].setGeometry(obj.rect())
            elif kind == QEvent.Type.Close and obj in self.dialogs:
                event.ignore()
                return True
            elif kind == QEvent.Type.KeyPress and obj in self.dialogs:
                return True
            elif kind == QEvent.Type.Shortcut and isinstance(obj, QShortcut):
                return obj.key().toString() != "Ctrl+Q"
        elif kind in _INPUT and isinstance(obj, QWidget):
            self.timer.start()
        elif kind == QEvent.Type.ApplicationDeactivate and not self.window._session_registered:
            self.lock()
        return False

    def lock(self):
        if not self.enabled:
            return
        self.generation += 1  # invalidate any verification still pumping Qt events
        if self.locked:
            return
        self.locked = True
        self.timer.stop()
        self.cover.notice.setText("Verify your identity to continue.")
        self.window.status.clearMessage()
        self.window.status.hide()
        self.stack.setCurrentWidget(self.cover)
        QToolTip.hideText()
        for widget in QApplication.topLevelWidgets():
            if widget.isVisible():
                self._conceal(widget)
        self.window._update_tray()
        self.unlock_button.setFocus()

    def unlock(self, cover):
        if not self.locked or not self.enabled:
            return
        generation = self.generation
        cover.unlock_button.setEnabled(False)
        try:
            result = _verify(self.ctx, cover, "Unlock Marked to view local activity and cases?")
        finally:
            cover.unlock_button.setEnabled(True)
        if generation != self.generation:
            cover.notice.setText("The session changed. Please try again.")
            return
        if result is not Verification.VERIFIED:
            cover.notice.setText(result.value)
            cover.unlock_button.setFocus()
            return
        self.reveal()

    def may_quit(self) -> bool:
        """Quitting ends Marked's own records, so it needs the owner as much as looking inside does."""
        if not self.enabled:
            return True
        if self.ctx._verifying:
            return False  # the question is already on screen
        self.window.bring_to_front()  # Windows asks over a window that can be seen
        self.lock()
        generation = self.generation
        covers = [self.cover, *(entry[0] for entry in self.dialogs.values())]
        for cover in covers:
            cover.quit_button.setEnabled(False)
        try:
            result = _verify(self.ctx, QApplication.activeModalWidget() or self.window,
                             "Quit Marked? It then stops recording when this computer is locked and unlocked.")
        finally:
            for cover in covers:
                if isValid(cover):
                    cover.quit_button.setEnabled(True)
        if result is Verification.VERIFIED and generation == self.generation:
            return True
        if result is not Verification.VERIFIED and result is not Verification.BUSY:
            self.ctx.repo.record_action("quit_marked", result.name.lower())
            session_observer.note(self.ctx.repo, session_observer.QUIT_REFUSED, result=result.name.lower())
            self.ctx.data_changed.emit()
        reason = "The session changed. Please try again." if result is Verification.VERIFIED else result.value
        for cover in covers:
            if isValid(cover):
                cover.notice.setText(f"Marked is still open. {reason}")
        return False

    def reveal(self):
        if not self.locked:
            return
        self.locked = False
        self.stack.setCurrentWidget(self.workspace)
        self.window._update_tray()
        self.timer.start()
        dialogs, self.dialogs = self.dialogs, {}
        for dialog, (shield, title, minimum, size, children) in dialogs.items():
            if isValid(dialog):
                shield.hide()
                shield.deleteLater()
                dialog.setWindowTitle(title)
                dialog.setMinimumSize(minimum)
                for child in children:
                    if isValid(child):
                        child.show()
                dialog.resize(size)
        self.unlocked.emit()
