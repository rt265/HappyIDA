from struct import unpack

import idaapi
import idc
import ida_bytes
import ida_kernwin

from ida_happy.actions import copy_to_clip
from ida_happy.miscutils import info, is_disasm_or_hexview

u16 = lambda x: unpack("<H", x)[0]
u32 = lambda x: unpack("<I", x)[0]
u64 = lambda x: unpack("<Q", x)[0]

DUMP_FORMAT_LABELS = [
    "Dump as string",
    "Dump as hex string",
    "Dump as C/C++ array (BYTE)",
    "Dump as C/C++ array (WORD)",
    "Dump as C/C++ array (DWORD)",
    "Dump as C/C++ array (QWORD)",
    "Dump as python list (BYTE)",
    "Dump as python list (WORD)",
    "Dump as python list (DWORD)",
    "Dump as python list (QWORD)",
]


def get_selected_range():
    t0 = idaapi.twinpos_t()
    t1 = idaapi.twinpos_t()
    view = idaapi.get_current_viewer()
    if idaapi.read_selection(view, t0, t1):
        start = t0.place(view).toea()
        end = t1.place(view).toea()
        return start, end - start + 1

    ea = idc.get_screen_ea()
    size = idc.get_item_size(ea)
    if size > 1:
        return ea, size

    return None


class DumpAsAction(idaapi.action_handler_t):
    ACTION_NAME_PREFIX = "happyida:dump_as_"

    @staticmethod
    def action_name(index):
        return "%s%d" % (DumpAsAction.ACTION_NAME_PREFIX, index)

    def __init__(self, index):
        super().__init__()
        self.index = index

    def activate(self, ctx):
        selected = get_selected_range()
        if selected is None:
            return 0

        start, size = selected
        data = ida_bytes.get_bytes(start, size)
        if not data:
            return 0

        name = idc.get_name(start, idc.GN_VISIBLE)
        if not name:
            name = "data"

        output = self.convert(data, size, name)
        info("Dump 0x%X - 0x%X (%u bytes) :" % (start, start + size, size))
        info(output)
        copy_to_clip(output)
        return 1

    def convert(self, data, size, name):
        if self.index == 0:
            return '"%s"' % "".join("\\x%02X" % b for b in data)
        elif self.index == 1:
            return "".join("%02X" % b for b in data)
        elif self.index == 2:
            output = "unsigned char %s[%d] = {" % (name, size)
            for i in range(size):
                if i % 16 == 0:
                    output += "\n    "
                output += "0x%02X, " % data[i]
            return output[:-2] + "\n};"
        elif self.index == 3:
            data += b"\x00"
            array_size = (size + 1) // 2
            output = "unsigned short %s[%d] = {" % (name, array_size)
            for i in range(0, size, 2):
                if i % 16 == 0:
                    output += "\n    "
                output += "0x%04X, " % u16(data[i : i + 2])
            return output[:-2] + "\n};"
        elif self.index == 4:
            data += b"\x00" * 3
            array_size = (size + 3) // 4
            output = "unsigned int %s[%d] = {" % (name, array_size)
            for i in range(0, size, 4):
                if i % 32 == 0:
                    output += "\n    "
                output += "0x%08X, " % u32(data[i : i + 4])
            return output[:-2] + "\n};"
        elif self.index == 5:
            data += b"\x00" * 7
            array_size = (size + 7) // 8
            output = "unsigned long %s[%d] = {" % (name, array_size)
            for i in range(0, size, 8):
                if i % 32 == 0:
                    output += "\n    "
                output += "0x%016X, " % u64(data[i : i + 8])
            return output[:-2] + "\n};"
        elif self.index == 6:
            return "[%s]" % ", ".join("0x%02X" % b for b in data)
        elif self.index == 7:
            data += b"\x00"
            return "[%s]" % ", ".join(
                "0x%04X" % u16(data[i : i + 2]) for i in range(0, size, 2)
            )
        elif self.index == 8:
            data += b"\x00" * 3
            return "[%s]" % ", ".join(
                "0x%08X" % u32(data[i : i + 4]) for i in range(0, size, 4)
            )
        elif self.index == 9:
            data += b"\x00" * 7
            return "[%s]" % ", ".join(
                "%#018X" % u64(data[i : i + 8]) for i in range(0, size, 8)
            ).replace("0X", "0x")
        return ""

    def update(self, ctx):
        if is_disasm_or_hexview(ctx.widget_type):
            return idaapi.AST_ENABLE_FOR_WIDGET

        return idaapi.AST_DISABLE_FOR_WIDGET


class XorDataAction(idaapi.action_handler_t):
    ACTION_NAME = "happyida:xor_data"

    def activate(self, ctx):
        selected = get_selected_range()
        if selected is None:
            return 0

        start, size = selected
        data = ida_bytes.get_bytes(start, size)
        if not data:
            return 0

        x = ida_kernwin.ask_long(0, "Xor with...")
        if x:
            x &= 0xFF
            info(
                "Xor 0x%X - 0x%X (%u bytes) with 0x%02X:"
                % (start, start + size, size, x)
            )
            info(repr("".join(chr(b ^ x) for b in data)))
        return 1

    def update(self, ctx):
        if is_disasm_or_hexview(ctx.widget_type):
            return idaapi.AST_ENABLE_FOR_WIDGET

        return idaapi.AST_DISABLE_FOR_WIDGET


class FillNopAction(idaapi.action_handler_t):
    ACTION_NAME = "happyida:fill_nop"

    def activate(self, ctx):
        t0 = idaapi.twinpos_t()
        t1 = idaapi.twinpos_t()
        view = idaapi.get_current_viewer()
        if not idaapi.read_selection(view, t0, t1):
            return 0

        start = t0.place(view).toea()
        end = t1.place(view).toea()
        size = end - start + 1
        ida_bytes.patch_bytes(start, b"\x90" * size)
        info("Fill 0x%X - 0x%X (%u bytes) with NOPs" % (start, end, size))
        return 1

    def update(self, ctx):
        if is_disasm_or_hexview(ctx.widget_type):
            return idaapi.AST_ENABLE_FOR_WIDGET

        return idaapi.AST_DISABLE_FOR_WIDGET
