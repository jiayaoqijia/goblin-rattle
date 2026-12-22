---
name: goblin-rattle
description: Use for inert archive member lookup, ELF headers, sections and static symbols, Mach-O architecture, segment and section inspection, PE section metadata and checked file-backed address ranges.
license: GPL-3.0-only
---

# goblin-rattle

Read README.md, SECURITY.md and SOUNDNESS.md before using this unaudited research port. Use synthetic, bounded byte slices only. Never execute, load, link, or extract a file. Treat strings as untrusted display data.

1. Depend on `//goblin` for the tested Rust facade. Call `Object::parse` with at least 16 bytes. For an empty ar archive call `Archive::parse` directly. Stop when parsing returns `None`.
2. Inspect an archive in original order with `get_at`. Lookup by name picks the final duplicate. Use `extract` only to borrow the bytes. Use `symbol_member` to follow an indexed symbol even with duplicate member names.
3. Match the concrete type. Read ELF headers, sections and static symbols, Mach-O command and segment data, or PE directory and section fields. For ELF call `tables()` separately for section and static symbol metadata. Handle a failed second pass. For thin Mach-O, select a segment by ordinal with `sections(i)`. Check `MachData` explicitly, distinguish missing bytes from zero-fill and handle invalid UTF-8 in either name. For fat Mach-O use `get(index)` to inspect one inner archive or thin object.
4. Request a complete nonempty region with `at_vaddr`, `at_vmaddr` or `at_rva`. Pass a PE RVA directly. Handle missing data explicitly. These methods do not synthesize zero-fill or authorize access to memory.
5. Use the proved record libraries for local obligations. Respect the field-length preconditions on low-level byte reads. Do not claim that Rust assembly or format conformance is proved.
6. Run the README quickstart on x86-64 Linux. Require a successful all-target build and the exact replay pass count before accepting a change.
