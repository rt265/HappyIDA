# HappyIDA

Make your IDA Happy will also make you Happy!

HappyIDA is an IDAPython plugin that adds a set of convenience utilities to the Hex‑Rays decompiler. It offers multiple functionalities:

- **Function parameter labeling** – Swift‑style labels, rename / type edits at the call site.
- **Clipboard helpers** – copy / paste names, types, and assign types directly from the clipboard.
- **SEH try/catch block support** – visual highlights and reconstruct try...catch clause in pseudocode view.
- **Function navigation** – double‑click on a vtable name to jump or search for the matching function.
- **Rust string prettifier** – automatically pretty‑prints Rust strings in decompiled pseudocode.
- **Copy Address** – quickly copy the address of the current line or item to the clipboard.
- **Data utilities** – dump a selection or item as a string, hex string, C array, or Python list; XOR data; fill with NOPs; paste HEX / BASE64 / ASCII data; dump memory to a file.
- **Address helpers** – copy RVA and file offset, jump to clipboard EA / FO, and jump with a different image base without rebasing the database.
- **Format string scan** – detect non-constant format arguments passed to printf-family sinks.

> [!NOTE]
> This is a fork from [HappyIDA/HappyIDA](https://github.com/HappyIDA/HappyIDA). I port functions from [LazyIDA](https://github.com/rt265/LazyIDA) to this plugin **using AI**.

## Installation

### Prerequisites

IDA Pro 9.5 or later (with Hex‑Rays support). I replaced deprecated APIs in IDA 9.5 and didn't test on older versions, so it may break :(

If you use older versions, I think `v1.1.0` may work.

> [!NOTE]
> You can't use HCLI to install my fork version. `ida-plugin.json` is and may not be updated because I don't want to affect [the upstream](https://github.com/HappyIDA/HappyIDA). You have to install manually.

### Manual Installation

1. Install the Python dependency: `pip install ida-settings`
2. Clone this repository into your IDA plugins directory. Usually it's:

- Windows: `%APPDATA%\Hex-Rays\IDA Pro\plugins\`
- macOS/Linux: `~/.idapro/plugins/`

3. Restart IDA.
4. If you find `[HappyIDA] Plugin initialized` in Output window, you are all set :)

## Configuration

HappyIDA can be customized using `hcli` plugin configuration commands. All features are enabled by default, but you can selectively enable or disable individual features.

To view available settings:
```bash
$ hcli plugin config HappyIDA list
 Key                     Value              Description
 seh_bgcolor             8FE0F8 (default)   The background color of the SEH highlight. Format: RRGGBB
 enable_param_label      true (default)     Enable parameter labeling
 enable_param_edit       true (default)     Enable parameter edit
 enable_param_sync_name  true (default)     Enable parameter sync name
 enable_param_sync_type  true (default)     Enable parameter sync type
 enable_func_navigate    true (default)     Enable function navigate
 enable_rust_string      true (default)     Enable rust string
 enable_seh_highlight    true (default)     Enable seh highlight
 enable_seh_rebuild      true (default)     Enable seh rebuild
 enable_copy_fo          true (default)     Enable copy file offset
 enable_goto_clipboard   true (default)     Enable jumping to clipboard address
 enable_copy_rva         true (default)     Enable copy RVA
 enable_dump_as          true (default)     Enable dumping selection in various formats
 enable_xor              true (default)     Enable xored data extraction
 enable_fill_nop         true (default)     Enable filling selection with NOPs
 enable_paste_data       true (default)     Enable pasting hex, base64 or ASCII data
 enable_dumper           true (default)     Enable dumping selected bytes to file
 enable_jumper           true (default)     Enable jumping by rebased address
 enable_format_scan      true (default)     Enable scanning format string vulnerabilities
```

To set a configuration value:
```bash
hcli plugin config HappyIDA set seh_bgcolor ABCDEF
```

**Note:** Changes to plugin settings require restarting IDA Pro to take effect.

## Plugin Structure

```
HappyIDA/
├─ ida-plugin.json                # IDA metadata (plugin name, author)
├─ main.py                        # Loader stub for IDA
├─ demo.cpp                       # Example C++ file for demo
├─ images/                        # README screenshots and GIFs
└─ ida_happy/                     # Core package
    ├─ __init__.py                # Plugin class and action registration
    ├─ miscutils.py               # Helpers (logging, type parsing, tags)
    ├─ undoutils.py               # Undo wrappers and status enum
    ├─ actions/                   # UI actions
    │   ├─ __init__.py
    │   ├─ dump.py
    │   ├─ paste_data.py
    │   ├─ dumper.py
    │   └─ jumper.py
    └─ modules/                   # Individual feature modules
        ├─ argument_labeler/
        │   ├─ __init__.py
        │   ├─ label.py
        │   ├─ edit.py
        │   ├─ sync_name.py
        │   └─ sync_type.py
        ├─ disasm_popup.py
        ├─ format_scan.py
        ├─ func_navigate.py
        ├─ rust_string.py
        └─ seh/
            ├─ __init__.py
            ├─ highlight.py
            └─ rebuild.py
```

### Modules

| Module | Functionality |
|--------|----------------|
| argument_labeler | Adds Swift‑style parameter labels, rename and retype directly at call sites. |
| disasm_popup | Attaches data utilities to the disassembly and hex dump context menus. |
| format_scan | Scans printf-family calls for non-constant format strings with Hex-Rays. |
| func_navigate | Double‑click vtable name → jump or search for matching function. |
| rust_string | Detects Rust binaries and pretty‑prints string literals in pseudocode view. |
| seh | Highlights structured exception handling blocks and rebuilds SEH try catch clause in pseudocode view. |

## Features & Usage

| Feature | How to use |
|---------|------------|
| Parameter Labeling | Swift‑style labels at call sites. Press `` ` `` to toggle labels on/off. |
| Copy / Paste Name | C / V for copy and paste name. |
| Copy / Paste Type | Ctrl-Alt-C / Ctrl-Alt-V for copy and paste type. |
| Copy Address | W to copy current address. |
| Edit Local Type | Press E on a highlighted variable to open IDA's type editor for that local. |
| Edit/Sync Parameter | Press N (rename) or Y (set type) on an argument in a call; double-click labels/args to sync names, or a cast to sync types. |
| Navigate Functions | Double‑click on a vtable entry or member pointer in pseudocode. |
| Rust String Pretty Print | Rust strings will be correctly printed in Hex‑Rays. |
| SEH Highlight | SEH blocks are visually highlighted. |
| Rebuild SEH | Rebuild SEH to reconstruct try/except blocks in pseudocode view. |
| Dump As | Right-click a selection or item → `Dump/`, then choose string, hex string, C/C++ array, or Python list. Output is copied to the clipboard. |
| Get Xored Data | Right-click a selection or item → Get xored data. |
| Fill with NOPs | Select bytes → Fill with NOPs. |
| Paste Data | Right-click → Paste Data, then apply HEX, BASE64, or ASCII input at the current address. |
| Lazy Dumper | Right-click → Lazy Dumper. Specify a base and size, then save the bytes to a file. |
| Lazy Jumper | Right-click → Lazy Jumper. Jump using a different image base without rebasing the database. |
| Copy RVA | Right-click → Copy RVA. |
| Copy FO | Shift-W in disassembly, hex dump, or pseudocode. |
| Goto Clipboard | Shift-G for EA, Ctrl-Shift-G for FO. |
| Format String Scan | Right-click in disassembly → Scan format string vulnerabilities. |

### Parameter labeling

Swift‑style labels are injected directly into call sites so argument intent is clear without jumping to the prototype.

No more memorizing parameters or bouncing back and forth.

Labels stay out of the way when the argument name and type already match the parameter.

Press `` ` `` to toggle parameter labels on or off in the pseudocode view.

![Parameter labeling](images/ParameterLabeling.png)

### Edit Parameter

When the cursor is on a label, use `N` to rename an argument or `Y` to set an argument type. This directly modifies the function parameter's name and type without needing to navigate into the function definition or manually modify it in function type.

![Edit Parameter](images/EditParameter.gif)

### Sync Parameter

Double-click a label to sync the parameter name to the argument, or double-click an argument name to sync it back into an parameter. The label hides itself once the argument already matches the parameter name and type.


![PropagateNameBack](images/PropagateNameBack.gif)

Bonus: double-click a type cast to sync the parameter type to the argument when they differ. Type sync follows the same flow as name sync.

![Propagate Type](images/PropagateType.gif)

### Copy / Paste Name

Press `C` to grab the highlighted identifier to the system clipboard, then press `V` to rename the current variable or function to that value.

It shines when a debug string exposes a function/variable name you want to reuse, or when diffing two IDA instances side by side. Copy in one window and paste-rename in the other.

![Copy PasteName](images/CopyPasteName.gif)

### Copy / Paste Type 

Works like Copy / Paste Name, but for types. Press `Ctrl+Alt+C` to copy the type of the highlighted function, variable, or member and store it as text in your system clipboard. Press `Ctrl+Alt+V` to apply that type to the item under your cursor. Since it re-parses the string from the clipboard, you can also copy any text that can be parsed as a type from Hex-Rays output and paste it back.

![Paste Type](images/PasteType.gif)

### Copy Address

Press `W` to copy the address of the current line or item to the clipboard. This works in Disassembly, Hexdump, and Pseudocode views.

### Edit Local Type

Press `E` on a highlighted variable to open IDA's type editor for that local. Useful when you want to refine a type beyond quick paste or cast adjustments.

![Edit Type](images/EditType.gif)

### SEH Rebuild and Highlight

IDA already can annotate Windows Structured Exception Handling (SEH) try/except blocks in assembly, but is still unable to produce the actual `__try` and `__except` blocks in decompilation view. Here we add some magic to make it work.

- Rebuild (experimental): Reconstructs missing `__try {} __except(...) {}` structures by microcode manipulation and ctree rewriting. This feature is currently in beta; please use it with caution.
- Highlight: SEH `__try` regions are colored in pseudocode. Highlight authored by [angelboy](https://github.com/scwuaptx).

Example output after rebuild:
![SEH](images/SEH.png)

You can toggle SEH highlighting from the pseudocode context menu (right-click).

![Toggle SEH](images/ToggleSEH.png)

Highlight color can be customized via `seh_bgcolor` setting in `hcli`, tweak it if you want a different tint.

### Navigate Functions 

Double-click a vtable entry or member pointer in pseudocode to jump to the target function. If there is no exact match, HappyIDA shows a partial-match candidate list. This helps with C++ polymorphism when overrides share a base member name but add prefixes or suffixes.

![Function Nav](images/FunctionNav.gif)

## Credits
- [NiNi](https://github.com/terrynini) 
- [HexRabbit](https://github.com/HexRabbit)
- [Angelboy](https://github.com/scwuaptx)
- [LazyIDA](https://github.com/L4ys/LazyIDA) by Lays, P4nda0s, and contributors for the data utilities, address helpers, and format string scanner. LazyIDA is licensed under the MIT License.

Special thanks to [patois](https://github.com/patois) for developing [HRDevHelper](https://github.com/patois/HRDevHelper), which was instrumental in the development of the SEH rebuilder feature.

## License

Licensed under the GPLv3 license. See [LICENSE](LICENSE) for details.
