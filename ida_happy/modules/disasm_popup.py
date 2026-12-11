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
from ida_happy.modules.format_scan import FormatScanAction


class DisasmPopupHook(idaapi.UI_Hooks):
    """attach data utilities to the disassembly and hex dump context menus"""

    def __init__(self, enabled_actions):
        super().__init__()
        self.enabled_actions = set(enabled_actions)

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
                if action in self.enabled_actions:
                    idaapi.attach_action_to_popup(widget, popup, action, None)

            for index in range(len(DUMP_FORMAT_LABELS)):
                action = DumpAsAction.action_name(index)
                if action in self.enabled_actions:
                    idaapi.attach_action_to_popup(widget, popup, action, "Dump/")

        if widget_type == ida_kernwin.BWN_DISASM and FormatScanAction.ACTION_NAME in self.enabled_actions:
            idaapi.attach_action_to_popup(widget, popup, FormatScanAction.ACTION_NAME, None)

    @staticmethod
    def has_selection_or_item():
        t0 = idaapi.twinpos_t()
        t1 = idaapi.twinpos_t()
        view = idaapi.get_current_viewer()
        return (
            idaapi.read_selection(view, t0, t1)
            or idc.get_item_size(idc.get_screen_ea()) > 1
        )
