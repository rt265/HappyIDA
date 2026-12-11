import idaapi
import idc

try:
    from PySide6 import QtCore
    from PySide6.QtWidgets import (
        QDialog,
        QHBoxLayout,
        QVBoxLayout,
        QLabel,
        QLineEdit,
        QMessageBox,
        QComboBox,
        QPushButton,
    )
except ImportError:
    from PyQt5 import QtCore
    from PyQt5.QtWidgets import (
        QDialog,
        QHBoxLayout,
        QVBoxLayout,
        QLabel,
        QLineEdit,
        QMessageBox,
        QComboBox,
        QPushButton,
    )

from ida_happy.miscutils import info, is_disasm_or_hexview, hex_cleaner

history_jmp_base = []


def tohex(x):
    x = hex(x)
    x = x.upper()
    x = x.replace("0X", "")
    return x


class JumperAction(idaapi.action_handler_t):
    ACTION_NAME = "happyida:lazy_jumper"

    def activate(self, ctx):
        JumperDialog()
        return 1

    def update(self, ctx):
        if is_disasm_or_hexview(ctx.widget_type):
            return idaapi.AST_ENABLE_FOR_WIDGET

        return idaapi.AST_DISABLE_FOR_WIDGET


class JumperDialog(QDialog):
    def __init__(self):
        super().__init__()
        self.cur_addr = idc.get_screen_ea()
        self.cur_image_base = idaapi.get_imagebase()

        self.setWindowTitle("Lazy Jumper")
        layout_main = QVBoxLayout()
        layout_main.addWidget(QLabel("Jump without rebase the idb."))

        layout_cur_base = QHBoxLayout()
        layout_cur_base.addWidget(QLabel("Current Base:"))
        self.edit_cur_base = QLineEdit()
        self.edit_cur_base.setText(tohex(self.cur_image_base))
        self.edit_cur_base.setEnabled(False)
        layout_cur_base.addWidget(self.edit_cur_base)

        layout_new_base = QHBoxLayout()
        self.combobox_new_base = QComboBox()
        layout_new_base.addWidget(QLabel("New Base:"))
        layout_new_base.addWidget(self.combobox_new_base)

        layout_target = QHBoxLayout()
        self.edit_target_addr = QLineEdit()
        self.edit_target_addr.returnPressed.connect(self.jmp_clicked)

        layout_target.addWidget(QLabel("Target Addr:"))
        layout_target.addWidget(self.edit_target_addr)

        for addr in history_jmp_base:
            self.combobox_new_base.addItem(addr)

        if len(history_jmp_base) > 0:
            self.combobox_new_base.setCurrentIndex(len(history_jmp_base) - 1)
        else:
            self.combobox_new_base.addItem(tohex(self.cur_image_base))
            self.combobox_new_base.setCurrentIndex(0)

        self.combobox_new_base.setEditable(True)
        self.btn_jmp = QPushButton("Jump")

        layout_main.addLayout(layout_cur_base)
        layout_main.addLayout(layout_new_base)
        layout_main.addLayout(layout_target)
        layout_main.addWidget(self.btn_jmp)
        self.btn_jmp.clicked.connect(self.jmp_clicked)

        self.setLayout(layout_main)
        self.show()
        self.exec()

    def keyPressEvent(self, event):
        key_code = event.key()
        if key_code == QtCore.Qt.Key_Escape:
            self.close()
        elif key_code == QtCore.Qt.Key_Enter:
            self.jmp_clicked()

    def jmp_clicked(self):
        try:
            target_base_hex = hex_cleaner(self.combobox_new_base.currentText())
            target = int(hex_cleaner(self.edit_target_addr.text()), 16)
            target_base = int(target_base_hex, 16)
        except ValueError:
            QMessageBox.warning(self, "Error", "Wrong numbers! please check!")
            return

        offset = target - target_base
        real_offset = offset + self.cur_image_base
        if target_base_hex not in history_jmp_base:
            history_jmp_base.append(target_base_hex)
        info(
            "original base: %x new base: %x offset:%x"
            % (self.cur_image_base, target_base, offset)
        )
        idc.jumpto(real_offset)
        self.close()
