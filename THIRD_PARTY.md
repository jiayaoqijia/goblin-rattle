# Provenance

- [goblin 0.10.7](https://crates.io/crates/goblin/0.10.7), MIT, copyright m4b 2016–2024. Source archive SHA-256 `17582616a7718cca54cec18e534a76c7c4aec11a8b9a85695712f262fd15a4c8`. The [license](licenses/goblin/LICENSE-MIT) is included. The crate supplies the reference behavior and is a test-only Cargo dependency. Its dependency versions and checksums are in [Cargo.lock](tests/oracle/Cargo.lock).
- [Rattle](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56) is a separate compiler and standard library checkout. It is not vendored.
- Layout references include [ar(5)](https://man.freebsd.org/cgi/man.cgi?query=ar&sektion=5), the [ELF ABI](https://gabi.xinuos.com/elf/07-pheader.html), [LLVM Mach-O declarations](https://llvm.org/docs/doxygen/BinaryFormat_2MachO_8h_source.html) and [Microsoft PE format](https://learn.microsoft.com/en-us/windows/win32/debug/pe-format).

Fixtures are synthesized for this project. The repository contains no upstream binary examples.
