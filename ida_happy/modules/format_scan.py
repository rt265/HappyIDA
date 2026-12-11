import idaapi
import ida_funcs
import ida_segment
import idautils
import idc
import ida_hexrays
import ida_kernwin

from ida_happy.miscutils import info

FORMAT_SINK_ARGS = {
    # printf family
    "printf": 0,
    "fprintf": 1,
    "sprintf": 1,
    "snprintf": 2,
    "dprintf": 1,
    "asprintf": 1,
    "vprintf": 0,
    "vfprintf": 1,
    "vsprintf": 1,
    "vsnprintf": 2,
    "vdprintf": 1,
    "vasprintf": 1,
    # glibc fortified variants
    "printf_chk": 1,
    "fprintf_chk": 2,
    "sprintf_chk": 3,
    "snprintf_chk": 4,
    "dprintf_chk": 2,
    "asprintf_chk": 2,
    "vprintf_chk": 1,
    "vfprintf_chk": 2,
    "vsprintf_chk": 3,
    "vsnprintf_chk": 4,
    "vdprintf_chk": 3,
    "vasprintf_chk": 2,
    # glibc internal aliases
    "io_printf": 0,
    "io_fprintf": 1,
    "io_sprintf": 1,
    "io_snprintf": 2,
    "io_vprintf": 0,
    "io_vfprintf": 1,
    "io_vsprintf": 1,
    "io_vsnprintf": 2,
    "io_wprintf": 0,
    "io_fwprintf": 1,
    "io_swprintf": 2,
    "io_vwprintf": 0,
    "io_vfwprintf": 1,
    "io_vswprintf": 2,
    # MSVC secure CRT variants
    "printf_s": 0,
    "fprintf_s": 1,
    "sprintf_s": 2,
    "snprintf_s": 3,
    "vprintf_s": 0,
    "vfprintf_s": 1,
    "vsprintf_s": 2,
    "vsnprintf_s": 3,
    "scprintf": 0,
    "vscprintf": 0,
    "printf_s_l": 0,
    "fprintf_s_l": 1,
    "sprintf_s_l": 2,
    "snprintf_s_l": 3,
    "vprintf_s_l": 0,
    "vfprintf_s_l": 1,
    "vsprintf_s_l": 2,
    "vsnprintf_s_l": 3,
    "printf_l": 0,
    "fprintf_l": 1,
    "sprintf_l": 1,
    "snprintf_l": 2,
    "vprintf_l": 0,
    "vfprintf_l": 1,
    "vsprintf_l": 1,
    "vsnprintf_l": 2,
    # TCHAR mappings
    "tprintf": 0,
    "ftprintf": 1,
    "stprintf": 1,
    "sntprintf": 2,
    "vtprintf": 0,
    "vftprintf": 1,
    "vstprintf": 1,
    "vsntprintf": 2,
    # wide-character variants
    "wprintf": 0,
    "fwprintf": 1,
    "swprintf": 2,
    "vwprintf": 0,
    "vfwprintf": 1,
    "vswprintf": 2,
    "wprintf_s": 0,
    "fwprintf_s": 1,
    "swprintf_s": 2,
    "snwprintf": 2,
    "snwprintf_s": 3,
    "vwprintf_s": 0,
    "vfwprintf_s": 1,
    "vswprintf_s": 2,
    "vsnwprintf_s": 3,
    "scwprintf": 0,
    "vscwprintf": 0,
    "wprintf_s_l": 0,
    "fwprintf_s_l": 1,
    "swprintf_s_l": 2,
    "snwprintf_s_l": 3,
    "vwprintf_s_l": 0,
    "vfwprintf_s_l": 1,
    "vswprintf_s_l": 2,
    "vsnwprintf_s_l": 3,
    "wprintf_l": 0,
    "fwprintf_l": 1,
    "swprintf_l": 2,
    "snwprintf_l": 2,
    "vwprintf_l": 0,
    "vfwprintf_l": 1,
    "vswprintf_l": 2,
    "vsnwprintf_l": 2,
    "wprintf_chk": 1,
    "fwprintf_chk": 2,
    "swprintf_chk": 4,
    "vwprintf_chk": 1,
    "vfwprintf_chk": 2,
    "vswprintf_chk": 4,
    # UCRT internal entry points
    "stdio_common_vfprintf": 2,
    "stdio_common_vsprintf": 3,
    "stdio_common_vsprintf_s": 3,
    "stdio_common_vsnprintf_s": 4,
    "stdio_common_vfwprintf": 2,
    "stdio_common_vswprintf": 3,
    "stdio_common_vswprintf_s": 3,
    "stdio_common_vsnwprintf_s": 4,
    # BSD format sinks
    "syslog": 1,
    "vsyslog": 1,
    "syslog_chk": 2,
    "err": 1,
    "verr": 1,
    "errx": 1,
    "verrx": 1,
    "warn": 0,
    "vwarn": 0,
    "warnx": 0,
    "vwarnx": 0,
}


def canonical_format_name(name):
    if not name:
        return ""
    name = name.split("@", 1)[0].lower()
    changed = True
    while changed:
        changed = False
        for prefix in ("__imp__", "__imp_", "j__", "j_"):
            if name.startswith(prefix):
                name = name[len(prefix) :]
                changed = True
        stripped = name.lstrip("_")
        if stripped != name:
            name = stripped
            changed = True
        for prefix in ("gi_", "mingw_"):
            if name.startswith(prefix):
                name = name[len(prefix) :]
                changed = True
        digits = len(name)
        while digits > 0 and name[digits - 1].isdigit():
            digits -= 1
        if 0 < digits < len(name) and name[digits - 1] == "_":
            name = name[: digits - 1]
            changed = True
    return name


def collect_format_sinks():
    sinks = {}
    for func_ea in idautils.Functions():
        name = canonical_format_name(idc.get_func_name(func_ea))
        if name in FORMAT_SINK_ARGS:
            sinks[func_ea] = name

    def import_callback(ea, name, ordinal):
        canonical = canonical_format_name(name)
        if canonical in FORMAT_SINK_ARGS:
            sinks[ea] = canonical
        return True

    for i in range(idaapi.get_import_module_qty()):
        idaapi.enum_import_names(i, import_callback)
    return sinks


def collect_format_callers(sinks):
    callers = set()
    for ea in sinks:
        for xref in idautils.XrefsTo(ea):
            func_ea = ida_funcs.get_func_start(xref.frm)
            if func_ea != idc.BADADDR:
                callers.add(func_ea)
    return callers


def is_readonly_address(ea):
    segment_info = ida_segment.segment_info_t()
    if not ida_segment.get_segment_info(segment_info, ea):
        return False
    return (segment_info.get_perm() & ida_segment.SEGPERM_WRITE) == 0


def is_constant_format(expr):
    op = expr.op
    if op == ida_hexrays.cot_str:
        return True
    if op in (ida_hexrays.cot_cast, ida_hexrays.cot_ref, ida_hexrays.cot_ptr):
        return is_constant_format(expr.x)
    if op in (ida_hexrays.cot_add, ida_hexrays.cot_sub, ida_hexrays.cot_idx):
        return is_constant_format(expr.x)
    if op == ida_hexrays.cot_tern:
        return is_constant_format(expr.y) and is_constant_format(expr.z)
    if op == ida_hexrays.cot_obj:
        return is_readonly_address(expr.obj_ea)
    if op == ida_hexrays.cot_num:
        return is_readonly_address(expr.n._value)
    return False


def unwrap_call_callee(expr):
    while expr is not None and expr.op in (
        ida_hexrays.cot_cast,
        ida_hexrays.cot_ref,
        ida_hexrays.cot_ptr,
    ):
        expr = expr.x
    return expr


class FormatScanVisitor(ida_hexrays.ctree_visitor_t):
    def __init__(self, cfunc, sinks, results, seen):
        ida_hexrays.ctree_visitor_t.__init__(self, ida_hexrays.CV_FAST)
        self.cfunc = cfunc
        self.sinks = sinks
        self.results = results
        self.seen = seen

    def visit_expr(self, expr):
        if expr.op != ida_hexrays.cot_call:
            return 0

        callee_expr = unwrap_call_callee(expr.x)
        callee = None
        if callee_expr is not None and callee_expr.op == ida_hexrays.cot_obj:
            callee = self.sinks.get(callee_expr.obj_ea)
        elif callee_expr is not None and callee_expr.op == ida_hexrays.cot_helper:
            canonical = canonical_format_name(callee_expr.helper)
            if canonical in FORMAT_SINK_ARGS:
                callee = canonical
        if callee is None:
            return 0

        arg_index = FORMAT_SINK_ARGS[callee]
        if arg_index >= len(expr.a):
            return 0

        fmt_arg = expr.a[arg_index]
        if is_constant_format(fmt_arg):
            return 0

        key = (expr.ea, callee)
        if key in self.seen:
            return 0
        self.seen.add(key)

        caller = idc.get_func_name(self.cfunc.entry_ea) or ""
        fmt = idaapi.tag_remove(fmt_arg.print1(self.cfunc))
        info("0x%X: Possible Vulnerability: %s, format = %s" % (expr.ea, callee, fmt))
        self.results.append(["0x%X" % expr.ea, caller, callee, fmt])
        return 0


def scan_format_strings_hexrays():
    sinks = collect_format_sinks()
    if not sinks:
        return []

    callers = sorted(collect_format_callers(sinks))
    results = []
    seen = set()
    total = len(callers)

    ida_kernwin.show_wait_box("Scanning format string vulnerabilities...")
    try:
        for i, func_ea in enumerate(callers):
            if ida_kernwin.user_cancelled():
                break
            if total > 1 and i % 8 == 0:
                ida_kernwin.replace_wait_box(
                    "Decompiling function %d/%d..." % (i + 1, total)
                )
            if canonical_format_name(idc.get_func_name(func_ea)) in FORMAT_SINK_ARGS:
                continue
            cfunc = ida_hexrays.decompile(func_ea)
            if cfunc is None:
                continue
            FormatScanVisitor(cfunc, sinks, results, seen).apply_to(cfunc.body, None)
    finally:
        ida_kernwin.hide_wait_box()

    results.sort(key=lambda item: int(item[0], 16))
    return results


class FormatStringChooser(idaapi.Choose):
    def __init__(self, title, items):
        idaapi.Choose.__init__(
            self,
            title,
            [["Address", 20], ["Function", 30], ["Call", 20], ["Format", 30]],
        )
        self.items = items
        self.icon = 45

    def GetItems(self):
        return self.items

    def SetItems(self, items):
        self.items = [] if items is None else items

    def OnClose(self):
        pass

    def OnGetLine(self, n):
        return self.items[n]

    def OnGetSize(self):
        return len(self.items)

    def OnSelectLine(self, n):
        idc.jumpto(int(self.items[n][0], 16))


class FormatScanAction(idaapi.action_handler_t):
    ACTION_NAME = "happyida:scan_format_strings"

    def activate(self, ctx):
        info("Finding format string vulnerabilities...")
        found = scan_format_strings_hexrays()
        if found:
            info("Done! %d possible vulnerabilities found." % len(found))
            FormatStringChooser("Format string vulnerabilities", found).Show()
        else:
            info("No format string vulnerabilities found.")
        return 1

    def update(self, ctx):
        if ctx.widget_type == ida_kernwin.BWN_DISASM:
            return idaapi.AST_ENABLE_FOR_WIDGET

        return idaapi.AST_DISABLE_FOR_WIDGET
