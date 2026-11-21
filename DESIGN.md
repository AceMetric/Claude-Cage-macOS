---
version: alpha
name: Cage
description: A compact desktop workbench for locally managed guest environments.
colors:
  primary: "#343434"
  surface: "#ffffff"
  chrome: "#f7f7f7"
  border: "#e8e8e8"
  text: "#363636"
  muted: "#737373"
  focus: "#909090"
typography:
  sans:
    fontFamily: '-apple-system, BlinkMacSystemFont, "Segoe UI", "PingFang SC", sans-serif'
    fontSize: "14px"
spacing:
  status-control-gap: "5px"
  desktop-status-gap: "12px"
components:
  status-button: {}
  modal: {}
---

# Cage workbench

Cage gives desktop users one place to start a guest, see its network state, and reach its tools. The guest display and active editor, terminal, or browser take visual priority. Keep controls close to the information they affect and use the established Chinese action labels.

## Runtime ownership

[The workbench stylesheet](ui/src/style.css) owns `--accent`, `--paper`, `--chrome`, `--line`, `--ink`, `--muted` and `--focus` and the default type stack. [Appearance](ui/src/appearance.css) and its existing theme provider apply user presets. The values above describe the default palette. Compare light and dark mode with the neighboring network and environment actions when changing a status control.

## Console and network checks

- Put the local macOS console beside the existing environment status controls. Use the workbench’s status button, Lucide icon size and keyboard focus rules. Keep its accessible name in the narrow window layout, where space permits only the icon.
- Keep the button footprint stable during the request. Use the existing progress icon and modal for failures. The AppKit window uses the system title bar, standard close and minimize buttons, and redirects focus to the guest display when raised.
- Network results use the existing checklist labels, icons and expandable evidence. The state and evidence text convey the outcome in both themes. Keep action names identical between the workbench and the native menu.
