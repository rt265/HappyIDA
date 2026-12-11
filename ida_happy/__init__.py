import idaapi
import idautils
import idc
import ida_hexrays
import ida_typeinf
import ida_kernwin
from ida_settings import get_current_plugin_setting
from .modules import (
    HexraysParamLabelHook, HexraysToggleParamLabelAction,
    HexraysLabelEditHook,
    HexraysLabelNameSyncHook,
    HexraysLabelTypeSyncHook,
    HexraysFuncNavigateHook,
    HexraysRustStringHook,
    HexraysMarkSEHHook,
    HexraysRebuildSEHHook,
    FormatScanAction,
    DisasmPopupHook,
)
from .actions import (
    CopyEAAction,
    CopyFOAction,
    GotoClipboardEAAction,
    GotoClipboardFOAction,
    CopyRVAAction,
    HexraysCopyNameAction,
    HexraysPasteNameAction,
    HexraysCopyTypeAction,
    HexraysPasteTypeAction,
    HexraysEditTypeAction,
    HexraysCopyEAAction,
    HexraysCopyFOAction,
    HexraysGotoClipboardEAAction,
    HexraysGotoClipboardFOAction,
)
from .actions.dump import (
    DUMP_FORMAT_LABELS,
    DumpAsAction,
    XorDataAction,
    FillNopAction,
)
from .actions.paste_data import PasteDataAction
from .actions.dumper import DumperAction
from .actions.jumper import JumperAction
from .miscutils import info, error, parse_type


class HappyIDAPlugin(idaapi.plugin_t):
    flags = idaapi.PLUGIN_HIDE
    comment = "HappyIDA"
    help = ""
    wanted_name = "HappyIDA"
    wanted_hotkey = ""

    def init(self):
        self.hexrays_inited = False
        self.hook_manager = None
        self.disasm_popup_hook = None
        self.registered_actions = []
        self.registered_hx_actions = []

        enable_copy_fo = get_current_plugin_setting("enable_copy_fo")
        enable_goto_clipboard = get_current_plugin_setting("enable_goto_clipboard")
        enable_copy_rva = get_current_plugin_setting("enable_copy_rva")
        enable_dump_as = get_current_plugin_setting("enable_dump_as")
        enable_xor = get_current_plugin_setting("enable_xor")
        enable_fill_nop = get_current_plugin_setting("enable_fill_nop")
        enable_paste_data = get_current_plugin_setting("enable_paste_data")
        enable_dumper = get_current_plugin_setting("enable_dumper")
        enable_jumper = get_current_plugin_setting("enable_jumper")
        enable_format_scan = get_current_plugin_setting("enable_format_scan")

        actions = [
            idaapi.action_desc_t(CopyEAAction.ACTION_NAME, "Copy address", CopyEAAction(), "W"),
        ]
        if enable_copy_fo:
            actions.append(idaapi.action_desc_t(CopyFOAction.ACTION_NAME, "Copy FO", CopyFOAction(), "Shift-W"))
        if enable_goto_clipboard:
            actions.append(idaapi.action_desc_t(GotoClipboardEAAction.ACTION_NAME, "Goto clipboard EA", GotoClipboardEAAction(), "Shift-G"))
            actions.append(idaapi.action_desc_t(GotoClipboardFOAction.ACTION_NAME, "Goto clipboard FO", GotoClipboardFOAction(), "Ctrl-Shift-G"))
        if enable_copy_rva:
            actions.append(idaapi.action_desc_t(CopyRVAAction.ACTION_NAME, "Copy RVA", CopyRVAAction()))
        if enable_xor:
            actions.append(idaapi.action_desc_t(XorDataAction.ACTION_NAME, "Get xored data", XorDataAction()))
        if enable_fill_nop:
            actions.append(idaapi.action_desc_t(FillNopAction.ACTION_NAME, "Fill with NOPs", FillNopAction()))
        if enable_paste_data:
            actions.append(idaapi.action_desc_t(PasteDataAction.ACTION_NAME, "Paste Data", PasteDataAction()))
        if enable_dumper:
            actions.append(idaapi.action_desc_t(DumperAction.ACTION_NAME, "Lazy Dumper", DumperAction()))
        if enable_jumper:
            actions.append(idaapi.action_desc_t(JumperAction.ACTION_NAME, "Lazy Jumper", JumperAction()))
        if enable_dump_as:
            for index, label in enumerate(DUMP_FORMAT_LABELS):
                actions.append(idaapi.action_desc_t(DumpAsAction.action_name(index), label, DumpAsAction(index)))

        for action in actions:
            idaapi.register_action(action)
            self.registered_actions.append(action.name)

        # Add hexrays ui callback
        if idaapi.init_hexrays_plugin():
            addon = idaapi.addon_info_t()
            addon.id = "tw.happyida.happyida"
            addon.name = "HappyIDA"
            addon.producer = "HappyIDA"
            addon.url = "https://github.com/HappyIDA/HappyIDA"
            addon.version = "0.9.0"
            idaapi.register_addon(addon)

            hx_actions = [
                idaapi.action_desc_t(HexraysCopyNameAction.ACTION_NAME, "Copy name", HexraysCopyNameAction(), "C"),
                idaapi.action_desc_t(HexraysPasteNameAction.ACTION_NAME, "Paste name", HexraysPasteNameAction(), "V"),
                idaapi.action_desc_t(HexraysCopyTypeAction.ACTION_NAME, "Copy type", HexraysCopyTypeAction(), "Ctrl-Alt-C"),
                idaapi.action_desc_t(HexraysPasteTypeAction.ACTION_NAME, "Paste type", HexraysPasteTypeAction(), "Ctrl-Alt-V"),
                idaapi.action_desc_t(HexraysEditTypeAction.ACTION_NAME, "Edit type", HexraysEditTypeAction(), "E"),
                idaapi.action_desc_t(HexraysCopyEAAction.ACTION_NAME, "Copy address", HexraysCopyEAAction(), "W"),
                idaapi.action_desc_t(HexraysToggleParamLabelAction.ACTION_NAME, "Toggle parameter label", HexraysToggleParamLabelAction(), "`"),
            ]
            if enable_copy_fo:
                hx_actions.append(idaapi.action_desc_t(HexraysCopyFOAction.ACTION_NAME, "Copy FO", HexraysCopyFOAction(), "Shift-W"))
            if enable_goto_clipboard:
                hx_actions.append(idaapi.action_desc_t(HexraysGotoClipboardEAAction.ACTION_NAME, "Goto clipboard EA", HexraysGotoClipboardEAAction(), "Shift-G"))
                hx_actions.append(idaapi.action_desc_t(HexraysGotoClipboardFOAction.ACTION_NAME, "Goto clipboard FO", HexraysGotoClipboardFOAction(), "Ctrl-Shift-G"))
            if enable_format_scan:
                hx_actions.append(idaapi.action_desc_t(FormatScanAction.ACTION_NAME, "Scan format string vulnerabilities", FormatScanAction()))

            for action in hx_actions:
                idaapi.register_action(action)
                self.registered_hx_actions.append(action.name)

            # Register hexrays hooks (gated by settings, default enabled)
            enable_param_label = get_current_plugin_setting("enable_param_label")
            hook_configs = [
                (HexraysParamLabelHook, enable_param_label),
                (HexraysLabelEditHook, enable_param_label and get_current_plugin_setting("enable_param_edit")),
                (HexraysLabelNameSyncHook, enable_param_label and get_current_plugin_setting("enable_param_sync_name")),
                (HexraysLabelTypeSyncHook, enable_param_label and get_current_plugin_setting("enable_param_sync_type")),
                (HexraysFuncNavigateHook, get_current_plugin_setting("enable_func_navigate")),
                (HexraysRustStringHook, get_current_plugin_setting("enable_rust_string")),
                (HexraysMarkSEHHook, get_current_plugin_setting("enable_seh_highlight")),
                (HexraysRebuildSEHHook, get_current_plugin_setting("enable_seh_rebuild")),
            ]
            
            self.hx_hooks = []
            for hook_class, is_enabled in hook_configs:
                if not is_enabled:
                    info(f"Hook {hook_class.__name__} is disabled in settings")
                    continue

                hook = hook_class()
                hook.hook()
                self.hx_hooks.append(hook)

            self.hexrays_inited = True

        popup_actions = set()
        if enable_xor:
            popup_actions.add(XorDataAction.ACTION_NAME)
        if enable_fill_nop:
            popup_actions.add(FillNopAction.ACTION_NAME)
        if enable_paste_data:
            popup_actions.add(PasteDataAction.ACTION_NAME)
        if enable_dumper:
            popup_actions.add(DumperAction.ACTION_NAME)
        if enable_jumper:
            popup_actions.add(JumperAction.ACTION_NAME)
        if enable_copy_rva:
            popup_actions.add(CopyRVAAction.ACTION_NAME)
        if enable_dump_as:
            popup_actions.update(DumpAsAction.action_name(index) for index in range(len(DUMP_FORMAT_LABELS)))
        if self.hexrays_inited and enable_format_scan:
            popup_actions.add(FormatScanAction.ACTION_NAME)

        self.disasm_popup_hook = DisasmPopupHook(popup_actions)
        self.disasm_popup_hook.hook()

        info('Plugin initialized')
        return idaapi.PLUGIN_KEEP

    def run(self, arg):
        pass

    def term(self):
        if self.disasm_popup_hook:
            self.disasm_popup_hook.unhook()

        # Unregister actions
        for action in self.registered_actions:
            idaapi.unregister_action(action)

        if self.hexrays_inited:
            # Unregister hexrays actions
            for action in self.registered_hx_actions:
                idaapi.unregister_action(action)

            # Unregister hexrays hook
            for hook in self.hx_hooks:
                hook.unhook()

            # TODO: what is this?
            idaapi.term_hexrays_plugin()

        info('Plugin terminated')
