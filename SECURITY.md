# Handling data

This research preview has no independent security audit. Keep inputs small, synthetic and under your control. Do not use parser success as authorization to execute, load, link, trust or extract an object.

- Limit input length, CPU time, address space, number of lookups and total bytes displayed. Different records can refer to the same bytes. Traversing all returned views can cost more than the file length.
- Archive member names, symbols, ELF interpreter strings and section names are untrusted. Escape them for display. Never join a name to a filesystem path. The parser only borrows slices.
- The adapter limits members, indexed symbols, ELF sections and static symbols, Mach commands and fat records to 65,535 each. Archive names and symbols, referenced ELF names and interpreter text are bounded at 4,096 bytes. Mach-O section access limits each segment to 65,535 rows. A section can point outside its declared segment even when its file bytes are present. Untrusted alignment exponents are metadata. Never use them for unchecked shifts or allocations. These bounds do not ensure resource availability.
- The comparison reader assumes a locally generated fixture file. It uses assertions and may panic on malformed vectors.
- Use private vulnerability reporting on the repository when available. Otherwise contact the maintainer privately. Provide a minimal inert reproducer, toolchain versions and the observed result. Do not attach real executables, secrets or proprietary files to a public issue.
