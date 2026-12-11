import idaapi
import idc
import ida_bytes

try:
    from PySide6.QtWidgets import (
        QDialog,
        QHBoxLayout,
        QVBoxLayout,
        QLabel,
        QLineEdit,
        QPushButton,
        QMessageBox,
        QFileDialog,
    )
except ImportError:
    from PyQt5.QtWidgets import (
        QDialog,
        QHBoxLayout,
        QVBoxLayout,
        QLabel,
        QLineEdit,
        QPushButton,
        QMessageBox,
        QFileDialog,
    )

from ida_happy.miscutils import info, is_disasm_or_hexview, hex_cleaner


class DumperAction(idaapi.action_handler_t):
    ACTION_NAME = "happyida:lazy_dumper"

    def activate(self, ctx):
        DumperDialog()
        return 1

    def update(self, ctx):
        if is_disasm_or_hexview(ctx.widget_type):
            return idaapi.AST_ENABLE_FOR_WIDGET

        return idaapi.AST_DISABLE_FOR_WIDGET


class DumperDialog(QDialog):
    def __init__(self):
        super().__init__()
        self.addr = idc.get_screen_ea()
        self.setWindowTitle("Lazy dumper.")

        layout_main = QVBoxLayout()
        layout_base = QHBoxLayout()
        layout_base.addWidget(QLabel("Base(HEX):"))
        self.edit_base = QLineEdit()
        layout_base.addWidget(self.edit_base)
        layout_size = QHBoxLayout()
        layout_size.addWidget(QLabel("Size(HEX):"))
        self.edit_size = QLineEdit()
        layout_size.addWidget(self.edit_size)

        self.btn_dump = QPushButton("Dump")

        layout_main.addLayout(layout_base)
        layout_main.addLayout(layout_size)
        layout_main.addWidget(self.btn_dump)
        self.edit_base.setText(hex(self.addr))

        self.setLayout(layout_main)
        self.btn_dump.clicked.connect(self.click_dump)

        self.show()
        self.exec()

    def click_dump(self):
        try:
            addr = int(hex_cleaner(self.edit_base.text()), 16)
            size = int(hex_cleaner(self.edit_size.text()), 16)
        except ValueError:
            QMessageBox.warning(self, "Error", "Wrong numbers! please check!")
            return

        info("dump from %x size:%x" % (addr, size))
        data = ida_bytes.get_bytes(addr, size)
        file_name, _ = QFileDialog.getSaveFileName(
            self, "File Saving", "", "All Files (*)"
        )
        if file_name:
            with open(file_name, "wb") as fp:
                fp.write(data)
            info("saved to : " + file_name)
            self.close()
