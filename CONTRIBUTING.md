# Contributing to WinRustCleaner

Thank you for contributing.

## Development setup

- Windows 10/11 (x64)
- Rust stable (`x86_64-pc-windows-msvc`)
- Visual Studio Build Tools with C++ workload and Windows 10/11 SDK

## Constraints

- Keep the project **zero external crate dependencies** (Rust `std` + direct Win32 FFI).
- Never weaken `is_hard_blocked_path` in `src/actions.rs` without strong justification and unit tests.
- Every cleanup operation must support dry-run preview and remain cancellable.

## Checks before opening a PR

```powershell
cargo test
cargo build --release
```

Please verify your changes also keep the GUI self-test passing:

```powershell
.\target\release\WinRustCleaner.exe --self-test-gui
```
