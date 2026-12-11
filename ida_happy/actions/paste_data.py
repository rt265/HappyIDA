import binascii
import base64

import idaapi
import idc
import ida_bytes

try:
    from PySide6.QtWidgets import (
        QDialog,
        QHBoxLayout,
        QVBoxLayout,
        QLabel,
        QRadioButton,
        QTextEdit,
        QPushButton,
        QMessageBox,
    )
except ImportError:
    from PyQt5.QtWidgets import (
        QDialog,
        QHBoxLayout,
        QVBoxLayout,
        QLabel,
        QRadioButton,
        QTextEdit,
        QPushButton,
        QMessageBox,
    )

from ida_happy.miscutils import is_disasm_or_hexview


class PasteDataAction(idaapi.action_handler_t):
    ACTION_NAME = "happyida:paste_data"

    def activate(self, ctx):
        PasteDataDialog(idc.get_screen_ea())
        return 1

    def update(self, ctx):
        if is_disasm_or_hexview(ctx.widget_type):
            return idaapi.AST_ENABLE_FOR_WIDGET

        return idaapi.AST_DISABLE_FOR_WIDGET


class PasteDataDialog(QDialog):
    def __init__(self, target_addr):
        super().__init__()
        self.addr = target_addr
        self.setWindowTitle("Paste data")

        layout_main = QVBoxLayout()
        layout_option = QHBoxLayout()
        layout_option.addWidget(QLabel("Input Type: "))
        self.option_types = [
            QRadioButton("HEX"),
            QRadioButton("BASE64"),
            QRadioButton("ASCII"),
        ]
        self.option_types[0].setChecked(True)
        for qcheck in self.option_types:
            layout_option.addWidget(qcheck)

        self.edit = QTextEdit()
        self.btn_apply = QPushButton("Apply")
        layout_main.addWidget(QLabel("Target Addr: %s " % hex(target_addr)[2:].upper()))
        layout_main.addLayout(layout_option)
        layout_main.addWidget(self.edit)
        layout_main.addWidget(self.btn_apply)
        self.btn_apply.clicked.connect(self.event_apply_onclicked)
        self.setLayout(layout_main)
        self.show()
        self.exec()

    def event_apply_onclicked(self):
        text = self.edit.toPlainText()
        try:
            if self.option_types[0].isChecked():
                text = text.strip()
                stop_words = [",", "0x", "{", "}", "H", "h", "[", "]", " ", "\n", ";"]
                for ch in stop_words:
                    text = text.replace(ch, "")
                data = bytearray(binascii.a2b_hex(text))
            elif self.option_types[1].isChecked():
                data = bytearray(base64.b64decode(text.strip()))
            else:
                data = bytearray(text.encode("utf-8"))
        except Exception as ex:
            QMessageBox.warning(self, "Error", "Invalid input: %s" % ex)
            return

        for i in range(len(data)):
            ida_bytes.patch_byte(self.addr + i, data[i])
        self.close()
