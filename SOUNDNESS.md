# What the proof covers

These are local, total specifications of byte decoding on x86-64 Linux. The AnTT models use lists and natural numbers. A successful `bazel build //...` checks the Rattle obligations against those specifications. It does not establish equivalence to every platform ABI or to upstream Goblin.

| Library | Machine-checked contract |
| --- | --- |
| [bin_span](bin_span/specs/Lib.antt) | Exact borrowed subrange or failure, subrange length and bounds, first separator position and both-endian 16/32/64-bit assembly. Low-level integer calls require a complete field at the given offset |
| [ar_frame](ar_frame/specs/Lib.antt) | Bounded ASCII decimal accumulator, 60-byte header trailer, size field, member extent and odd-length newline pad. Success advances by exactly 60 plus body size plus parity, within the input |
| [format_view](format_view/specs/Lib.antt) | Eight-byte profile identification, valid ELF encoding and class, table extents in bounds, five big-endian fields of a classic Mach fat record |
| [elf_meta](elf_meta/specs/Lib.antt) | Selected file-header values and all eight program-header fields in both widths and byte orders |
| [elf_tables](elf_tables/specs/Lib.antt) | ELF section directory, all section and static symbol row fields, binding/type/visibility and function/import predicates, length to a NUL within the supplied cap and table |
| [mach_meta](mach_meta/specs/Lib.antt) | Six thin header fields, command type and length, segment numeric fields. Every accepted command consumes at least eight bytes within the supplied region |
| [mach_sections](mach_sections/specs/Lib.antt) | First-NUL lengths of both 16-byte name fields, seven native numeric fields, low-byte type, masked attributes and backing class. A file-backed result requires the whole range in bounds |
| [pe_meta](pe_meta/specs/Lib.antt) | PE signature and five COFF fields, PE32 or PE32+ optional fields, section location, lengths and characteristics |
| [file_map](file_map/specs/Lib.antt) | Exact nonempty range translation, address-end bound at 2⁶⁴, relative displacement and containment in both extents and the file |

In particular, translating a range beginning at address `a` with base `b` and file offset `f` returns `i` only when `a + f = b + i` over natural numbers. The requested byte count must be positive. The last byte can lie at the maximum address. No address is dereferenced.

## Tested assembly

Rust chooses records, checks additional format conventions, maintains indexes, and builds metadata views. Its loops, name resolution, field wiring, error policy and resource usage do not carry these proofs. In particular, parsing a valid header does not validate optional record contents. The contracts do not establish namespace uniqueness, absence of overlapping ranges, termination of callers, loader behavior, or the correctness of the toolchain and trusted runtime.

The locked test generator independently parses in-memory fixtures using upstream Goblin. The replay compares decoded values, raw and extended archive names, borrowed contents, symbol lookup, duplicate-name selection, ELF program, section and symbol fields, load-command sizes, segment bytes, native section fields and names, fat slice selection and PE sections and directory pairs. It checks boundary cases separately, including cross-endian reads and synthetic address limits against a wider arithmetic model. Prefix checks and rejection cases exercise this port's policy only. Upstream is intentionally more permissive for some inputs. Fixture counts measure individual inputs, not every field or assertion.

## Exclusions

The supported profile is listed in [README.md](README.md). Unknown data and unsupported layouts may be rejected. Conversely, a parsed object may contain invalid records outside the inspected profile. No compatibility claim extends to the full upstream API. See [SECURITY.md](SECURITY.md) for data and resource limits.

## Reproduction count

The deterministic corpus contains 1,280 inputs. They comprise 64 archives, 256 program-header ELF files, 256 relocatable ELF files, 512 thin Mach-O files, 128 PE images and 64 universal Mach-O containers. Both widths and both byte orders are exercised for ELF and thin Mach-O. Half of the thin Mach-O inputs include six sections across two segments, covering 1,536 rows. The generator compares against Goblin's native segment iterator, which yields empty data for zero-fill and missing ranges. Distinguishing those cases is a separate obligation of this port. The replay also checks invalid UTF-8, fixed-width fields, section grouping, raw relocation lengths, name boundaries and storage classification for every low-byte type. The PE images use little-endian fields with zero or sixteen directories, including two distinct nonzero address/size pairs in the latter case. The additional address-range grid checks 8,000 calls without increasing the input count.

The generator's 1,621,536-byte output with the pinned dependencies has SHA-256 `792044f1dee14edbf819cb476fe2d2d3c1621ab1c6e08b54308ff431de6a974e`.

## Wrong-value checks

Each of [24 individual changes](evidence/controls.tsv) made a Rattle build fail with an open return-value goal. The first seven target the original byte and record readers. Nine came from an independent review of those readers, three target the ELF table extension and five target Mach-O sections. Two of the Mach-O section changes came from a further independent review. Each was checked in isolation with unchanged contracts and proofs. The table records the exact original text, replacement and first open result goal. The restored all-target builds succeeded.

To repeat one check in a disposable copy, locate its unique original expression in the source path, substitute only the replacement and build the indicated library. For example, changing the ELF32 program count to read the stride field should leave the header return contract open when building `//elf_meta`. An interrupted build or a parser or type error supplies no evidence. Restore the original source and run the entire quickstart.
