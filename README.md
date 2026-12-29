# UmberFinchScan

Portable, read-only forensic scanner that checks whether **Umber Finch** — the encrypted device-check module Anthropic shipped inside Claude Desktop from **15 to 27 December 2026** and removed in **20.3155.2** — is present or left traces on a Windows computer.

It produces an **HTML + JSON report** with a verdict.

- **Read-only**: it never deletes, changes or sends anything.
- **Portable**: one `.exe` on .NET Framework 4.0 (included in every Windows 7 SP1+). No installation.
- **Machine-independent**: checks any Windows PC; no hard-coded paths or data from the author's machine.

## Usage

```cmd
escanear.cmd            normal scan (recommended)
escanear-admin.cmd      same, with elevation (reads BAM, Prefetch, WindowsApps)
```

Without administrator privileges the tool still runs, but BAM and Prefetch are skipped — the report lists that under limitations.

Options (`escanear.cmd /help`):

| Option | Effect |
|---|---|
| `/rapido` | skip whole-disk filename scan |
| `/profundo` | deep content scan of the whole machine (slow) |
| `/discos C,D` | drives to scan (default: all fixed drives) |
| `/pasta <dir>` | extra directory to scan |
| `/saida <dir>` | report directory (default: `Desktop\umber-finch-relatorios`) |
| `/abrir` | open the HTML report when done |
| `/nohtml` `/nojson` | skip that output format |

Exit code: `0` clean · `1` attention · `2` finding (usable in automation).

## What it checks

1. **Claude Desktop MSIX/Store packages**: installed version, real package folder, size, `umber-finch` filename check.
2. **Classic installs** (Electron/Squirrel): `%LOCALAPPDATA%\AnthropicClaude`, `Programs\Claude`, etc.
3. **Claude data folders and logs**: activity inside the 15–27/12/2026 window and content scan of logs.
4. **Registry**: uninstall entries, MUICache (executed installers), BackgroundAccessApplications, PushNotifications, CommitHistory, `claude://` protocol, browser native-messaging hosts.
5. **Execution evidence**: Prefetch, BAM, UserAssist, Amcache, running processes.
6. **Leftover installers** in Temp/Downloads and the Recycle Bin.
7. **Claude Code CLI**: context only (the module was not distributed there).
8. **Filenames** across the selected drives: looks for `umber` + `finch`.
9. **Content** of Claude folders, including the real MSIX package folder resolved from the registry (`C:\Program Files\WindowsApps` itself is not listable without elevation).

### Content patterns

- **Strong (critical artifact)**: `umber-finch`, `umber_finch`, `umberfinch`, `umber finch`, `4002574122`.
- **Weak (note)**: `device_check_token`, `deviceCheck`, `device_check`, `risk-control`, `fraudpreventiontest`.

`device_check_token` is a **known residual**: the fixed 20.3155.2 build still calls this endpoint. On its own it does **not** indicate the Umber Finch module, and the report says so explicitly.

## Verdicts

| Verdict | Meaning |
|---|---|
| **ARTEFATO ENCONTRADO** | a file named after the module or a strong signature was found |
| **EXPOSIÇÃO POSSÍVEL** | Claude Desktop installed in a version older than the fix |
| **ATENÇÃO** | Claude Desktop activity between 15 and 27/12/2026 |
| **LIMPO** | Claude Desktop present, fixed version, no artifacts |
| **SEM CLAUDE DESKTOP** | the module cannot have been installed through this path |

## What the report does NOT prove

- Absence of a file does not prove absence of execution: the module was encrypted, could be deleted by an app update, and left no permanent copy.
- The module did not record keystrokes; it counted keyboard/mouse events over 5 second windows.
- Execution history expires (BAM ~7 days, Amcache ~30 days); Prefetch may be disabled.
- A formatted disk erases all traces.

## Build

```cmd
compila.cmd
```

Uses the .NET Framework C# compiler already present in Windows (`%WINDIR%\Microsoft.NET\Framework64\v4.0.30319\csc.exe`). No external dependencies.

## Repository layout

```
ferramentas/umber-finch-scan/
  umber-finch-scan.exe     compiled executable
  compila.cmd              build script
  escanear.cmd             normal launcher
  escanear-admin.cmd       elevated launcher
  LEIA-ME.md               Portuguese documentation
  Fonte/UmberFinchScan.cs  C# source
```

## References

- Anthropic Help Center — *Removing a fraud prevention test from Claude* (29/12/2026)
- LiteLoaderCC — *claude-risk-control-report* (analysis of `umber-finch.bin`)
- The Crosscheck — fact-check of the published numbers (136 fields, keystrokes)

## Credits

- Created by Joao Barbosa ([@obarbosa2020](https://github.com/obarbosa2020)).
- Co-authored by **DeepSeek V4.1 Flash 1214** (AI assistant).

## License

MIT — see [LICENSE](LICENSE).
