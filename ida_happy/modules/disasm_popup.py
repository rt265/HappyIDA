import idaapi
import idc
import ida_kernwin

from ida_happy.actions import CopyRVAAction
from ida_happy.actions.dump import (
    DUMP_FORMAT_LABELS,
    DumpAsAction,
    XorDataAction,
    FillNopAction,
)
from ida_happy.actions.paste_data import PasteDataAction
from ida_happy.actions.dumper import DumperAction
from ida_happy.actions.jumper import JumperAction
from ida_happy.miscutils import is_disasm_or_hexview


class DisasmPopupHook(idaapi.UI_Hooks):
    """attach data utilities to the disassembly and hex dump context menus"""

    def __init__(self, format_scan_action=None):
        super().__init__()
        self.format_scan_action = format_scan_action

    def finish_populating_widget_popup(self, widget, popup):
        widget_type = idaapi.get_widget_type(widget)
        if not is_disasm_or_hexview(widget_type):
            return

        if self.has_selection_or_item():
            for action in (
                XorDataAction.ACTION_NAME,
                FillNopAction.ACTION_NAME,
                PasteDataAction.ACTION_NAME,
                DumperAction.ACTION_NAME,
                JumperAction.ACTION_NAME,
                CopyRVAAction.ACTION_NAME,
            ):
                idaapi.attach_action_to_popup(widget, popup, action, None)

            for index in range(len(DUMP_FORMAT_LABELS)):
                idaapi.attach_action_to_popup(
                    widget, popup, DumpAsAction.action_name(index), "Dump/"
                )

        if widget_type == ida_kernwin.BWN_DISASM and self.format_scan_action:
            idaapi.attach_action_to_popup(widget, popup, self.format_scan_action, None)

    @staticmethod
    def has_selection_or_item():
        t0 = idaapi.twinpos_t()
        t1 = idaapi.twinpos_t()
        view = idaapi.get_current_viewer()
        return (
            idaapi.read_selection(view, t0, t1)
            or idc.get_item_size(idc.get_screen_ea()) > 1
        )
