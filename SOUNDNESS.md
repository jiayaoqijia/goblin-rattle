# What the proof covers

These are local, total specifications of byte decoding on x86-64 Linux. The AnTT models use lists and natural numbers. A successful `bazel build //...` checks the Rattle obligations against those specifications. It does not establish equivalence to every platform ABI or to upstream Goblin.

| Library | Machine-checked contract |
| --- | --- |
| [bin_span](bin_span/specs/Lib.antt) | Exact borrowed subrange or failure, subrange length and bounds, first separator position and both-endian 16/32/64-bit assembly. Low-level integer calls require a complete field at the given offset |
| [ar_frame](ar_frame/specs/Lib.antt) | Bounded ASCII decimal accumulator, 60-byte header trailer, size field, member extent and odd-length newline pad. Success advances by exactly 60 plus body size plus parity, within the input |
| [format_view](format_view/specs/Lib.antt) | Eight-byte profile identification, valid ELF encoding and class, table extents in bounds, five big-endian fields of a classic Mach fat record |
| [elf_meta](elf_meta/specs/Lib.antt) | Selected file-header values and all eight program-header fields in both widths and byte orders |
| [mach_meta](mach_meta/specs/Lib.antt) | Six thin header fields, command type and length, segment numeric fields. Every accepted command consumes at least eight bytes within the supplied region |
| [pe_meta](pe_meta/specs/Lib.antt) | PE signature and five COFF fields, PE32 or PE32+ optional fields, section location, lengths and characteristics |
| [file_map](file_map/specs/Lib.antt) | Exact nonempty range translation, address-end bound at 2⁶⁴, relative displacement and containment in both extents and the file |

In particular, translating a range beginning at address `a` with base `b` and file offset `f` returns `i` only when `a + f = b + i` over natural numbers. The requested byte count must be positive. The last byte can lie at the maximum address. No address is dereferenced.

## Tested assembly

Rust chooses records, checks additional format conventions, maintains indexes, and builds metadata views. Its loops, name resolution, field wiring, error policy and resource usage do not carry these proofs. In particular, parsing a valid header does not validate optional record contents. The contracts do not establish namespace uniqueness, absence of overlapping ranges, termination of callers, loader behavior, or the correctness of the toolchain and trusted runtime.

The locked test generator independently parses in-memory fixtures using upstream Goblin. The replay compares decoded values, raw and extended archive names, borrowed contents, symbol lookup, duplicate-name selection, entry and program fields, load-command sizes, segment bytes, fat slice selection and PE sections. It checks boundary cases separately, including cross-endian reads and synthetic address limits against a wider arithmetic model. Prefix checks and rejection cases exercise this port's policy only. Upstream is intentionally more permissive for some inputs. Fixture counts measure individual inputs, not every field or assertion.

## Exclusions

The supported profile is listed in [README.md](README.md). Unknown data and unsupported layouts may be rejected. Conversely, a parsed object may contain invalid records outside the inspected profile. No compatibility claim extends to the full upstream API. See [SECURITY.md](SECURITY.md) for data and resource limits.

## Reproduction count

The deterministic corpus contains 768 inputs. They comprise 64 archives, 256 ELF files, 256 thin Mach-O files, 128 PE images and 64 universal Mach-O containers. Both widths and both byte orders are exercised for ELF and thin Mach-O. The PE images use little-endian fields and zero directory entries. The additional address-range grid checks 8,000 calls without increasing the input count.

The generator's 664,608-byte output with the pinned dependencies has SHA-256 `972a3956ab7388b6047c92dcc7b7b8a59a45ea72a1dc603c76adc9cd183fdd84`.
