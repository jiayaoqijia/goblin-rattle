# ![goblin-rattle](docs/logo.svg)

Inspect archive members, ELF sections and symbols, Mach-O segments and sections, and PE image sections in borrowed bytes. A GPL-3.0-only research port of [goblin 0.10.7](https://docs.rs/goblin/0.10.7/goblin/).

**Unaudited research preview.** Use controlled synthetic data. There is no loader or full-file validator.

- **Proved** — Rattle checks the values returned by the byte, bounds, range and record readers against AnTT specifications.
- **Tested** — Rust assembles native objects, resolves names and builds lookup indexes. A pinned upstream parser supplies comparison results.
- **Missing** — full Goblin API compatibility, dynamic linking metadata, Mach-O symbols, PE imports and exports, COFF objects and several archive variants.

See the [proof boundary](SOUNDNESS.md) and [handling rules](SECURITY.md) before using the reader.

## Inspect a member

Depend on `//goblin`. Member data and names borrow the original input. The reader allocates record vectors and lookup indexes. No member is written to disk.

```rust
fn inspect(bytes: &[u8]) -> Option<(u16, usize)> {
    let archive = goblin::Archive::parse(bytes)?;
    let member = archive.symbol_member("sample")?;
    let elf = goblin::Elf::parse(member.data)?;
    Some((elf.e_machine, elf.tables()?.syms.len()))
}
```

The example follows the symbol index directly. Lookup with `extract` resolves a duplicate name to the last member, even if a symbol originally referenced an earlier member. Use `get_at` for unambiguous access in file order. Member names, interpreter strings and section names are inert metadata. Never interpret them as trusted paths.

## Quickstart

Use x86-64 Linux, Bazel 9.3.1, Cargo and [Rattle](https://github.com/anthropics/rattle/tree/3237c1496bb7566637d2bacf51c67d8c984d4e56) at the linked revision in a sibling directory named `rattle`. The initial Cargo run may fetch the locked test dependencies. From this repository root run

```bash
bazel build //...
mkdir -p build
cargo run --quiet --locked --manifest-path tests/oracle/Cargo.toml > build/vectors
bazel-bin/tests/vector_test/vector_test build/vectors
```

Require a successful build and the replay output `1280 passed, 0 failed`. The generator constructs synthetic data in memory. It never opens system binaries. The replay accepts the generated file only.

## Supported profile

| Entry point | Inspected data | Important limits |
| --- | --- | --- |
| `Object::parse` | Dispatch on at least 16 bytes | Returns `None` for unsupported or rejected inputs |
| `Archive::parse` | Traditional names, GNU long names, one 32-bit SysV symbol index, embedded BSD names and borrowed contents | Requires newline padding after odd members, valid UTF-8 names and nonempty payloads for embedded names. No thin archives, BSD indexes or Windows second linker member |
| `Elf::parse` | 32/64-bit, both byte orders, entry, machine, flags, program headers and a single interpreter | Standard program-header stride. No extended program count or dynamic tables |
| `Elf::tables` | Optional second pass for sections, names and the final static symbol table. SHT_NOBITS has no file data | At most 65,535 sections and static symbols each. No SHN_XINDEX on symbols, dynamic symbol lookup or compressed section expansion |
| `MachO::parse` | Thin 32/64-bit, both byte orders, command boundaries and segment metadata | Other command bodies remain opaque. No Mach-O symbol decoding |
| `MachO::sections` | Section and segment names, addresses, size, file and relocation offsets, count, alignment exponent, type, attributes and storage class | Up to 65,535 rows per call. Relocations stay raw. No reserved fields or validation of declared virtual addresses |
| `MultiArch::parse` | Classic big-endian fat records and aligned slices. `get` reads a single thin Mach-O or archive | Only `get` requires a payload of at least 16 bytes. No 64-bit fat offsets or recursive containers. No overlap or CPU consistency checks |
| `PE::parse` | PE32 and PE32+ image headers, up to 16 raw directory pairs, section headers and data | No COFF objects, TE, long section names through string tables, imports, exports or certificates |

`at_vaddr`, `at_vmaddr` and `at_rva` borrow a nonempty contiguous window from one file-backed range. The first matching range wins. ELF uses PT_LOAD only. Mach-O honors SG_HIGHVM. PE takes an image-relative RVA. It excludes both RVAs and translated file positions below SizeOfHeaders. A nonzero virtual size excludes raw tail padding. None of these implement operating-system memory mappings.

### Archive names

Only embedded BSD index names are reserved. A traditional or GNU `__.SYMDEF` is an ordinary name. Use explicit slash-prefixed decimal offsets into the GNU name table. This port retains an ordinary numeric identifier literally even when the table is present. Every reference must begin at an entry boundary and end at a newline. The reader checks UTF-8 only on referenced entries. Its 4,096-byte cap applies before removing the final slash or trimming embedded BSD NUL padding.

### Optional ELF tables

`Elf::parse` inspects program headers independently. Call `tables()` to check section and symbol ranges and resolve their names from linked string tables. A malformed table can make this second step fail after program headers succeeded. The result carries raw fields and borrowed names. Only referenced strings require UTF-8. Section counts and name-table indexes may use their extended encodings through section zero. The reader rejects SHN_XINDEX on a symbol and returns other st_shndx values as raw metadata without checking section membership. `Sym::is_import()` matches the upstream binding-and-value heuristic. It accepts global or weak symbols with zero value and ignores section membership. It does not establish that an import is used or resolvable.

### Native Mach-O sections

Call `sections(i)` with the original segment ordinal, starting at zero. This index ignores unrelated load commands and remains in file order even if the public segment vector is reordered. The result follows section order. `name()` and `segname()` read the two names from the section record. The containing load command can have a different name or no name. Each field ends at its first NUL or at 16 bytes. Invalid UTF-8 returns `None` for the text while the raw fields remain available.

```rust
fn backed_section_count(bytes: &[u8], segment: usize) -> Option<usize> {
    let object = goblin::MachO::parse(bytes)?;
    let rows = object.sections(segment)?;
    Some(rows.iter().filter(|s| matches!(s.data, goblin::MachData::File(_))).count())
}
```

Inspect `MachData::File(bytes)`, `MachData::ZeroFill` and `MachData::Truncated` separately. A valid empty file slice, an unbacked section and a missing range would otherwise all appear empty. `relocation_bytes` exposes complete eight-byte entries when the declared range fits. These are original file bytes. No relocation is applied.

### Cost of inspection

Archive parsing builds ordered indexes over members and symbols. Name and symbol lookup use logarithmically many comparisons. Looking up a member by ordinal takes constant time. ELF tables and Mach-O sections allocate their row vectors on every explicit call. Keep a result for repeated queries. Address lookup scans the program headers, segments or PE sections until it finds a range that covers the complete request.

## Formal verification

```mermaid
flowchart LR
  B[Inert bytes] --> F[Checked format and spans]
  F --> H[Checked records]
  H --> A[Rust metadata assembly]
  A --> V[Borrowed views]
  G[Pinned Goblin parser] --> T[Comparison tests]
  V --> T
```

The nine Rattle libraries use `#![total]`. Their contracts specify values, including failures. The adapter in `goblin/src/lib.rs`, the comparison generator and the replay are tested Rust. See [SOUNDNESS.md](SOUNDNESS.md) for the proof boundary and [THIRD_PARTY.md](THIRD_PARTY.md) for provenance.

The pinned replay checks 1,280 synthetic inputs. In addition, [24 wrong-value changes](evidence/controls.tsv) each left a return-value proof goal open. These controls exercise the record contracts. They do not test every parser decision or establish production readiness.
