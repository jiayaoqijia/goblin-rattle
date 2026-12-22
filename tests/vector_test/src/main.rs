// SPDX-License-Identifier: GPL-3.0-only
//! Consume the separate, locked upstream generator's output.
use goblin::{Archive, Object};

struct Expected<'a>(&'a [u8]);
impl<'a> Expected<'a> {
    fn number(&mut self) -> u64 {
        let (x, tail) = self.0.split_at(8);
        self.0 = tail;
        u64::from_le_bytes(x.try_into().unwrap())
    }
    fn blob(&mut self) -> &'a [u8] {
        let n = self.number() as usize;
        let (x, tail) = self.0.split_at(n);
        self.0 = tail;
        x
    }
}

fn compare(xs: &[u8], mut expected: Expected, case: usize) -> usize {
    macro_rules! same {
        ($($v:expr),+) => {$(assert_eq!($v as u64,expected.number(),"case {} {}",case,stringify!($v));)+}
    }
    let kind = match Object::parse(xs).unwrap_or_else(|| panic!("case {case} rejected")) {
        Object::Archive(a) => {
            same!(1, a.len());
            for i in 0..a.len() {
                let m = a.get_at(i).unwrap();
                same!(m.header_offset, m.offset, m.size());
                assert_eq!(m.extended_name().as_bytes(), expected.blob());
                assert_eq!(m.raw_name().as_bytes(), expected.blob());
                assert_eq!(m.data, expected.blob());
            }
            assert!(a.get_at(a.len()).is_none());
            same!(a.members().len());
            for name in a.members() {
                assert_eq!(name.as_bytes(), expected.blob());
                assert_eq!(a.extract(name).unwrap(), expected.blob());
            }
            for sym in ["alpha", "absent", "omega"] {
                assert_eq!(
                    a.member_of_symbol(sym).unwrap_or("").as_bytes(),
                    expected.blob()
                );
            }
            assert_eq!(a.extract("short.o"), Some(b"last occurrence".as_slice()));
            assert_eq!(a.extract("absent"), None);
            0
        }
        Object::Elf(e) => {
            same!(
                2,
                e.is_64,
                e.little_endian,
                e.e_type,
                e.e_machine,
                e.entry,
                e.e_flags,
                e.program_headers.len()
            );
            assert_eq!(e.interpreter.unwrap_or("").as_bytes(), expected.blob());
            let table = e.tables().expect("ELF section metadata");
            same!(table.section_headers.len(), table.syms.len());
            for h in &table.section_headers {
                same!(
                    h.sh_name,
                    h.sh_type,
                    h.sh_flags,
                    h.sh_addr,
                    h.sh_offset,
                    h.sh_size,
                    h.sh_link,
                    h.sh_info,
                    h.sh_addralign,
                    h.sh_entsize
                );
                assert_eq!(h.name.as_bytes(), expected.blob());
                if let Some(data) = h.data {
                    assert_eq!(data, expected.blob());
                }
            }
            for sym in &table.syms {
                same!(
                    sym.st_name,
                    sym.st_info,
                    sym.st_other,
                    sym.st_shndx,
                    sym.st_value,
                    sym.st_size,
                    sym.st_bind(),
                    sym.st_type(),
                    sym.st_visibility(),
                    sym.is_function(),
                    sym.is_import()
                );
                assert_eq!(sym.name.as_bytes(), expected.blob());
            }
            for p in &e.program_headers {
                same!(
                    p.p_type, p.p_flags, p.p_offset, p.p_vaddr, p.p_paddr, p.p_filesz, p.p_memsz,
                    p.p_align
                );
                assert_eq!(p.data, expected.blob());
                if p.p_type == 1 {
                    assert_eq!(e.at_vaddr(p.p_vaddr, p.data.len()), Some(p.data));
                    assert_eq!(
                        e.at_vaddr(e.entry, 1),
                        Some(&p.data[(e.entry - p.p_vaddr) as usize..][..1])
                    );
                    assert_eq!(e.at_vaddr(p.p_vaddr, p.data.len() + 1), None);
                    assert_eq!(e.at_vaddr(p.p_vaddr + p.p_filesz, 1), None);
                }
            }
            1
        }
        Object::Mach(mut m) => {
            let total: usize = m.load_commands.iter().map(|c| c.bytes.len()).sum();
            same!(
                3,
                m.is_64,
                m.little_endian,
                m.cputype,
                m.cpusubtype,
                m.filetype,
                m.flags,
                m.load_commands.len(),
                total
            );
            for c in &m.load_commands {
                same!(c.cmd, c.bytes.len());
            }
            same!(m.segments.len());
            assert!(m.sections(m.segments.len()).is_none());
            for (i, s) in m.segments.iter().enumerate() {
                same!(
                    s.vmaddr, s.vmsize, s.fileoff, s.filesize, s.maxprot, s.initprot, s.nsects,
                    s.flags
                );
                assert_eq!(s.name, expected.blob());
                assert_eq!(s.data, expected.blob());
                let sections = m.sections(i).unwrap();
                assert_eq!(sections.len(), s.nsects as usize);
                for (k, row) in sections.iter().enumerate() {
                    assert_eq!(row.sectname, expected.blob());
                    assert_eq!(row.segname, expected.blob());
                    assert_eq!(row.name().unwrap().as_bytes(), expected.blob());
                    assert_eq!(row.segname().unwrap().as_bytes(), expected.blob());
                    same!(
                        row.addr, row.size, row.offset, row.align, row.reloff, row.nreloc,
                        row.flags
                    );
                    assert_eq!(row.section_type(), row.flags as u8);
                    assert_eq!(row.attributes(), row.flags & 0xffffff00);
                    assert_eq!(row.is_zero_fill(), i == 1);
                    let bytes = expected.blob();
                    use goblin::MachData;
                    match i * 3 + k {
                        0 => {
                            assert_eq!(row.data, MachData::File(bytes));
                            assert_eq!(bytes, b"metadata");
                            assert_eq!(row.relocation_bytes, Some(&[0u8; 16][..]));
                        }
                        1 => {
                            assert_eq!(row.data, MachData::File(bytes));
                            assert!(bytes.is_empty());
                            assert_eq!(row.name().unwrap().len(), 16);
                        }
                        2 => {
                            assert!(bytes.is_empty());
                            assert_eq!(row.data, MachData::Truncated);
                        }
                        _ => {
                            assert!(bytes.is_empty());
                            assert_eq!(row.data, MachData::ZeroFill);
                        }
                    }
                }
                if s.filesize == 0 {
                    assert_eq!(m.at_vmaddr(s.vmaddr, 1), None);
                } else {
                    let base = if s.flags & 1 == 0 {
                        s.vmaddr
                    } else {
                        s.vmaddr + s.vmsize - s.filesize
                    };
                    assert_eq!(m.at_vmaddr(base, s.data.len()), Some(s.data));
                    assert_eq!(m.at_vmaddr(base, s.data.len() + 1), None);
                    if base != s.vmaddr {
                        assert_eq!(m.at_vmaddr(s.vmaddr, 1), None);
                    }
                }
            }
            if m.segments.first().is_some_and(|s| s.nsects > 0) {
                m.segments.reverse();
                assert_eq!(m.sections(0).unwrap()[0].name(), Some("__data"));
                assert_eq!(m.sections(1).unwrap()[0].name(), Some("__bss"));
            }
            2
        }
        Object::Fat(f) => {
            same!(5, f.arches.len());
            for (idx, arch) in f.arches.iter().enumerate() {
                same!(
                    arch.cputype,
                    arch.cpusubtype,
                    arch.offset,
                    arch.size,
                    arch.align
                );
                assert_eq!(arch.data, expected.blob());
                match f.get(idx).unwrap() {
                    goblin::SingleArch::MachO(m) => {
                        same!(3, m.cputype, m.segments.len());
                    }
                    goblin::SingleArch::Archive(a) => {
                        same!(1, a.len());
                    }
                }
            }
            assert!(f.get(f.arches.len()).is_none());
            4
        }
        Object::PE(p) => {
            same!(
                4,
                p.machine,
                p.time_date_stamp,
                p.characteristics,
                p.is_lib,
                p.is_64,
                p.entry,
                p.image_base,
                p.section_alignment,
                p.file_alignment,
                p.size_of_image,
                p.size_of_headers,
                p.directories.len(),
                p.sections.len()
            );
            for &(address, length) in &p.directories {
                same!(address, length);
            }
            for s in &p.sections {
                same!(
                    s.virtual_size,
                    s.virtual_address,
                    s.size_of_raw_data,
                    s.pointer_to_raw_data,
                    s.characteristics
                );
                assert_eq!(s.name, expected.blob());
                assert_eq!(s.data, expected.blob());
                if s.size_of_raw_data == 0 {
                    assert!(p.at_rva(s.virtual_address, 1).is_none());
                } else {
                    let n = s.virtual_size as usize;
                    assert_eq!(p.at_rva(s.virtual_address, n), Some(&s.data[..n]));
                    assert_eq!(p.at_rva(s.virtual_address, n + 1), None);
                    assert_eq!(
                        p.at_rva(p.entry, 1),
                        Some(&s.data[(p.entry - s.virtual_address) as usize..][..1])
                    );
                }
            }
            3
        }
    };
    assert!(expected.0.is_empty());
    kind
}

fn boundaries() {
    assert_eq!(format_view::table(1, 2, 3, 7), Some(6));
    assert_eq!(format_view::table(1, 2, 3, 6), None);
    assert_eq!(format_view::table(1, 0, 0, 1), None);
    assert_eq!(format_view::table(usize::MAX, 1, 1, usize::MAX), None);
    assert_eq!(
        format_view::table(0, u32::MAX, u32::MAX, usize::MAX),
        Some((u32::MAX as usize).pow(2))
    );
    for i in 0..20 {
        assert_eq!(format_view::arch(&[0; 20][..i]), None);
    }
    for i in 0..8 {
        assert_eq!(format_view::identify(&[0; 8][..i]), None);
    }
    for class in [0, 1, 2, 3] {
        for order in [0, 1, 2, 3] {
            for version in [0, 1, 2] {
                let xs = [127, b'E', b'L', b'F', class, order, version, 0];
                assert_eq!(
                    format_view::identify(&xs).is_some(),
                    matches!(class, 1 | 2) && matches!(order, 1 | 2) && version == 1
                );
            }
        }
    }

    assert!(Archive::parse(b"!<arch>\n").unwrap().is_empty());
    assert!(Object::parse(b"!<arch>\n").is_none());
    assert_eq!(ar_frame::decimal(b"123   "), Some(123));
    assert_eq!(ar_frame::decimal(b"9999999999"), Some(9999999999));
    for bad in [
        b"12 3".as_slice(),
        b"",
        b" ",
        b" 1",
        b"-1",
        b"10000000000",
        b"\xff",
    ] {
        assert_eq!(ar_frame::decimal(bad), None);
    }
    let mut rec = vec![32; 62];
    rec[48] = b'1';
    rec[58..].copy_from_slice(b"\x60\nZ\n");
    assert_eq!(ar_frame::member(&rec), Some((1, 62)));
    for i in 0..62 {
        assert_eq!(ar_frame::member(&rec[..i]), None);
    }
    for i in [48, 58, 59, 61] {
        let mut bad = rec.clone();
        bad[i] = b'x';
        assert_eq!(ar_frame::member(&bad), None);
    }
    assert_eq!(bin_span::span(&rec, usize::MAX, 1), None);
    assert_eq!(bin_span::span(&rec, 1, usize::MAX), None);
    assert_eq!(bin_span::span(&rec, 62, 0), Some(b"".as_slice()));
    for n in 0..112 {
        let xs = vec![0; n];
        assert_eq!(elf_meta::header(&xs, false, true).is_some(), n >= 64);
        assert_eq!(elf_meta::program(&xs, true, false).is_some(), n >= 32);
        assert_eq!(mach_meta::segment(&xs, false, true).is_some(), n >= 72);
        assert_eq!(mach_meta::segment(&xs, true, false).is_some(), n >= 56);
        assert_eq!(pe_meta::section(&xs).is_some(), n >= 40);
        assert_eq!(pe_meta::optional(&xs), None);
        assert_eq!(mach_meta::command(&xs, false), None);
    }
    for addr in [0, 1, 7, u64::MAX - 1, u64::MAX] {
        for n in [0, 1, 2, 8, usize::MAX] {
            for base in [0, 1, 7, u64::MAX - 1, u64::MAX] {
                for start in [0, 1, 7, u64::MAX] {
                    for limit in [0, 7, 8, usize::MAX] {
                        for (extent, size) in [(0, 0), (7, 8), (9, 7), (u64::MAX, u64::MAX)] {
                            let end = addr as u128 + n as u128;
                            let lo = base as u128;
                            let off = start as u128 + (addr as u128).saturating_sub(lo);
                            let ok = n != 0
                                && addr >= base
                                && end <= 1u128 << 64
                                && end <= lo + extent as u128
                                && end <= lo + size as u128
                                && off + n as u128 <= limit as u128;
                            assert_eq!(
                                file_map::offset(addr, n, base, extent, start, size, limit),
                                ok.then_some(off as usize)
                            );
                        }
                    }
                }
            }
        }
    }
}

fn append_member(out: &mut Vec<u8>, name: &str, body: &[u8]) {
    let mut raw = [32; 60];
    raw[..name.len()].copy_from_slice(name.as_bytes());
    let n = body.len().to_string();
    raw[48..48 + n.len()].copy_from_slice(n.as_bytes());
    raw[58..].copy_from_slice(b"\x60\n");
    out.extend(raw);
    out.extend(body);
    if body.len() % 2 != 0 {
        out.push(b'\n');
    }
}

fn archive_cases() {
    let header = b"!<arch>\n";
    let mut names = header.to_vec();
    append_member(&mut names, "//", b"__.SYMDEF/\nother/\n\xff\n");
    append_member(&mut names, "__.SYMDEF/", b"ordinary");
    append_member(&mut names, "/0", b"gnu");
    append_member(&mut names, "0", b"numeric");
    append_member(&mut names, "/11", b"string");
    let archive = Archive::parse(&names).unwrap();
    assert_eq!(archive.get_at(0).unwrap().extended_name(), "__.SYMDEF");
    assert_eq!(archive.get_at(1).unwrap().extended_name(), "__.SYMDEF");
    assert_eq!(archive.extract("__.SYMDEF"), Some(b"gnu".as_slice()));
    assert_eq!(archive.extract("0"), Some(b"numeric".as_slice()));
    assert_eq!(archive.extract("other"), Some(b"string".as_slice()));
    for (label, body) in [
        ("#1/9", b"__.SYMDEF!".as_slice()),
        ("#1/3", b"a\0b!"),
        ("#1/3", b"abc"),
    ] {
        let mut raw = header.to_vec();
        append_member(&mut raw, label, body);
        assert!(Archive::parse(&raw).is_none());
    }
    for (pool, key) in [
        (b"one/\n".as_slice(), "/1"),
        (b"one/\n", "/5"),
        (b"one/", "/0"),
        (b"/\n", "/0"),
        (b"\xff\n", "/0"),
    ] {
        let mut raw = header.to_vec();
        append_member(&mut raw, "//", pool);
        append_member(&mut raw, key, b"body");
        assert!(Archive::parse(&raw).is_none());
    }
    let mut indexed = header.to_vec();
    let mut index = vec![0, 0, 0, 3];
    index.extend([0; 12]);
    index.extend(b"original\0twice\0twice\0");
    append_member(&mut indexed, "/", &index);
    let first = indexed.len() as u32;
    append_member(&mut indexed, "same/", b"old");
    append_member(&mut indexed, "same/", b"new");
    let third = indexed.len() as u32;
    append_member(&mut indexed, "third/", b"other");
    indexed[72..76].copy_from_slice(&first.to_be_bytes());
    indexed[76..80].copy_from_slice(&first.to_be_bytes());
    indexed[80..84].copy_from_slice(&third.to_be_bytes());
    let a = Archive::parse(&indexed).unwrap();
    assert_eq!(a.symbol_member("original").unwrap().data, b"old");
    assert_eq!(
        a.extract(a.member_of_symbol("original").unwrap()),
        Some(b"new".as_slice())
    );
    assert_eq!(a.member_of_symbol("twice"), Some("third"));
    for bad in [first + 60, u32::MAX] {
        indexed[72..76].copy_from_slice(&bad.to_be_bytes());
        assert!(Archive::parse(&indexed).is_none());
    }
}

fn fat_cases(xs: &[u8]) {
    use goblin::{MultiArch, SingleArch};
    let second = u32::from_be_bytes(xs[36..40].try_into().unwrap()) as usize;
    for bad in [b"!<arch>\n".as_slice(), b"unknown bytes...", &xs[..16]] {
        let mut changed = xs[..second].to_vec();
        changed.extend(bad);
        changed[40..44].copy_from_slice(&(bad.len() as u32).to_be_bytes());
        let f = MultiArch::parse(&changed).unwrap();
        assert!(matches!(f.get(0), Some(SingleArch::MachO(_))));
        assert!(f.get(1).is_none());
    }
    for (off, val) in [(36, second as u32 - 1), (36, 28), (40, u32::MAX), (44, 32)] {
        let mut changed = xs.to_vec();
        changed[off..off + 4].copy_from_slice(&val.to_be_bytes());
        assert!(MultiArch::parse(&changed).is_none());
    }
}

fn pe_cases(xs: &[u8]) {
    use goblin::PE;
    let pe = PE::parse(xs).unwrap();
    let table = 152 + if pe.is_64 { 240 } else { 224 };
    let mut changed = xs.to_vec();
    let mut set = |off: usize, start: u32| {
        changed.copy_from_slice(xs);
        changed[off..off + 4].copy_from_slice(&start.to_le_bytes());
        changed.clone()
    };
    assert_eq!(
        PE::parse(&set(table + 20, 0)).unwrap().at_rva(4096, 2),
        None
    );
    assert_eq!(PE::parse(&set(table + 12, 0)).unwrap().at_rva(0, 2), None);
    assert!(PE::parse(&set(table - 132, 17)).is_none());
    assert!(PE::parse(&set(table + 8, 0))
        .unwrap()
        .at_rva(4096, 512)
        .is_some());
    assert!(PE::parse(&set(table + 8, 1024))
        .unwrap()
        .at_rva(4096, 513)
        .is_none());
    changed[148..150].copy_from_slice(&32u16.to_le_bytes());
    assert!(PE::parse(&changed).is_none());
    let mut overlay = xs.to_vec();
    for (off, v) in [(8, 1u32), (48, 4), (52, 4096), (56, 4), (60, 520)] {
        overlay[table + off..table + off + 4].copy_from_slice(&v.to_le_bytes());
    }
    overlay[512] = 3;
    overlay[520..524].copy_from_slice(b"next");
    let parsed = PE::parse(&overlay).unwrap();
    assert_eq!(parsed.at_rva(4096, 1), Some([3].as_slice()));
    assert_eq!(parsed.at_rva(4096, 4), Some(b"next".as_slice()));
}

fn mach_cases() {
    use goblin::MachO;
    // A 32-bit little-endian opaque command followed by a segment with one section.
    let mut xs = vec![0; 28 + 8 + 56 + 68 + 1];
    for (off, v) in [
        (0, 0xfeedfaceu32),
        (16, 2),
        (20, 132),
        (28, 0x1234),
        (32, 8),
        (36, 1),
        (40, 124),
        (84, 1),
    ] {
        xs[off..off + 4].copy_from_slice(&v.to_le_bytes());
    }
    let obj = MachO::parse(&xs).unwrap();
    assert_eq!(obj.segments.len(), 1);
    assert_eq!(obj.segments[0].nsects, 1);
    assert_eq!(obj.load_commands[0].cmd, 0x1234);
    let rows = obj.sections(0).unwrap();
    assert_eq!(rows.len(), 1);
    assert_eq!(rows[0].name(), Some(""));
    assert_eq!(rows[0].segname(), Some(""));
    assert!(obj.sections(1).is_none());
    let mut odd = xs.clone();
    let row = 36 + 56;
    odd[row] = 255;
    odd[row + 16..row + 32].copy_from_slice(b"0123456789abcdef");
    odd[row + 48..row + 52].fill(255);
    odd[row + 52] = 1;
    let rows = MachO::parse(&odd).unwrap().sections(0).unwrap();
    assert_eq!(rows[0].name(), None);
    assert_eq!(rows[0].sectname[0], 255);
    assert_eq!(rows[0].segname(), Some("0123456789abcdef"));
    assert!(rows[0].relocation_bytes.is_none());
    // At EOF a zero-sized section is backed, but even one more byte
    // makes it unavailable. The raw relocation span is checked independently.
    let end = odd.len() as u32;
    odd[row + 40..row + 44].copy_from_slice(&end.to_le_bytes());
    odd[row + 48..row + 52].copy_from_slice(&(end - 7).to_le_bytes());
    let rows = MachO::parse(&odd).unwrap().sections(0).unwrap();
    assert_eq!(rows[0].data, goblin::MachData::File(&[]));
    assert!(rows[0].relocation_bytes.is_none());
    odd[row + 36] = 1;
    odd[row + 48..row + 52].copy_from_slice(&(end - 8).to_le_bytes());
    let rows = MachO::parse(&odd).unwrap().sections(0).unwrap();
    assert_eq!(rows[0].data, goblin::MachData::Truncated);
    assert_eq!(rows[0].relocation_bytes, Some(&odd[odd.len() - 8..]));

    for n in 0..=80 {
        let row = &[0; 80][..n];
        assert_eq!(mach_sections::fields(row, true, false).is_some(), n >= 68);
        assert_eq!(mach_sections::fields(row, false, true).is_some(), n >= 80);
        assert_eq!(mach_sections::names(row).is_some(), n >= 32);
    }
    for a in 0..=16 {
        for b in 0..=16 {
            let mut row = [1u8; 32];
            if a < 16 {
                row[a] = 0;
            }
            if b < 16 {
                row[16 + b] = 0;
            }
            assert_eq!(mach_sections::names(&row), Some((a, b)));
        }
    }
    for kind in 0..=255u32 {
        for attr in [0u32, 0xffffff00, 0x200] {
            let flags = attr | kind;
            let zero = matches!(kind, 1 | 12 | 18);
            assert_eq!(mach_sections::attributes(flags), (kind as u8, attr, zero));
            for (off, n, len) in [
                (0, 0, 0),
                (1, 1, 2),
                (1, 2, 2),
                (u32::MAX, u64::MAX, usize::MAX),
                (1, u64::MAX, usize::MAX),
            ] {
                let status = if zero {
                    1
                } else if off as u128 + n as u128 <= len as u128 {
                    0
                } else {
                    2
                };
                assert_eq!(mach_sections::storage(flags, off, n, len), status);
            }
        }
    }
    for (off, v) in [(36, 25u32), (20, 133), (84, 2), (40, 123)] {
        let mut bad = xs.clone();
        bad[off..off + 4].copy_from_slice(&v.to_le_bytes());
        assert!(MachO::parse(&bad).is_none());
    }
}

fn section_cases(xs: &[u8]) {
    use goblin::Elf;
    let e = Elf::parse(xs).unwrap();
    let (h, stride, w) = if e.is_64 { (64, 64, 8) } else { (52, 40, 4) };
    let table = e.tables().unwrap();
    assert_eq!(table.section_headers[2].data, None);
    assert_eq!(table.syms[1].name, "local_name");
    assert!(table.syms[2].is_import() && table.syms[2].is_function());
    let mut changed = xs.to_vec();
    // Exercise extended section counts independently of the string table index.
    let set = |dest: &mut [u8], pos: usize, width: usize, n: u8| {
        dest[pos..pos + width].fill(0);
        let last = if e.little_endian {
            pos
        } else {
            pos + width - 1
        };
        dest[last] = n;
    };
    set(&mut changed, h - 4, 2, 0);
    set(&mut changed, h + 8 + 3 * w, w, 6);
    let count = Elf::parse(&changed)
        .unwrap()
        .tables()
        .unwrap()
        .section_headers
        .len();
    assert_eq!(count, 6);
    changed.copy_from_slice(xs);
    // A second, shorter static table comes before the actual one.
    changed.copy_within(h + 4 * stride..h + 5 * stride, h + stride);
    let row = if e.is_64 { 24 } else { 16 };
    set(&mut changed, h + stride + 8 + 3 * w, w, row);
    assert_eq!(
        Elf::parse(&changed).unwrap().tables().unwrap().syms.len(),
        4
    );
    let first_named = table.section_headers[4].sh_offset as usize + row as usize;
    changed.copy_from_slice(xs);
    set(&mut changed, first_named, 4, 7);
    assert_eq!(
        Elf::parse(&changed).unwrap().tables().unwrap().syms[1].name,
        "name"
    );
    let index = first_named + if e.is_64 { 6 } else { 14 };
    set(&mut changed, index, 2, 55);
    assert_eq!(
        Elf::parse(&changed).unwrap().tables().unwrap().syms[1].st_shndx,
        55
    );
    changed[index..index + 2].fill(255);
    assert!(Elf::parse(&changed).unwrap().tables().is_none());
    changed.copy_from_slice(xs);
    let position = h + 4 * stride + 8 + 4 * w;
    changed[position..position + 4].fill(0);
    assert!(Elf::parse(&changed).unwrap().tables().is_none());
    let bytes = table.section_headers[3].sh_offset as usize;
    changed.copy_from_slice(xs);
    changed[bytes + 1] = 255;
    assert!(Elf::parse(&changed).unwrap().tables().is_none());
    for i in 0..64 {
        let bytes = &[0; 64][..i];
        assert_eq!(
            elf_tables::section(bytes, false, e.is_64).is_some(),
            i >= stride
        );
        assert_eq!(
            elf_tables::symbol(bytes, true, e.is_64).is_some(),
            i >= if e.is_64 { 24 } else { 16 }
        );
    }
    assert_eq!(elf_tables::name_size(b"abc\0", 1, 2), Some(2));
    assert_eq!(elf_tables::name_size(b"abc\0", 1, 1), None);
    assert_eq!(elf_tables::name_size(b"abc", 1, 8), None);
    assert_eq!(elf_tables::name_size(b"abc", usize::MAX, 8), None);
}

fn main() {
    archive_cases();
    mach_cases();
    boundaries();
    let data = std::fs::read(std::env::args().nth(1).expect("expected fixture path")).unwrap();
    let mut cases = Expected(&data);
    let mut counts = [0usize; 5];
    while !cases.0.is_empty() {
        let xs = cases.blob();
        let answer = Expected(cases.blob());
        let k = compare(xs, answer, counts.iter().sum());
        if counts[k] < 8 {
            match Object::parse(xs).unwrap() {
                Object::Archive(a) => {
                    // The symbol index requires both alpha and omega before lookup succeeds.
                    let valid = [
                        a.get_at(4).unwrap().header_offset,
                        a.get_at(5).unwrap().header_offset,
                    ];
                    for i in 0..xs.len() {
                        assert_eq!(
                            Object::parse(&xs[..i]).is_some(),
                            valid.contains(&i),
                            "ar prefix {i}"
                        );
                    }
                }
                Object::Elf(e) if e.e_type == 1 => {
                    section_cases(xs);
                    for i in 0..xs.len() {
                        assert!(goblin::Elf::parse(&xs[..i])
                            .and_then(|e| e.tables())
                            .is_none());
                    }
                }
                obj => {
                    if matches!(obj, Object::PE(_)) {
                        pe_cases(xs);
                    }
                    if matches!(obj, Object::Fat(_)) {
                        fat_cases(xs);
                    }
                    for i in 0..xs.len() {
                        assert!(
                            Object::parse(&xs[..i]).is_none(),
                            "unexpected prefix {i} in kind {k}"
                        );
                    }
                }
            }
        }
        counts[k] += 1;
    }
    assert_eq!(counts, [64, 512, 512, 128, 64]);
    println!(
        "{} passed, 0 failed (upstream archive/ELF/Mach-O/PE/fat {:?})",
        counts.iter().sum::<usize>(),
        counts
    );
}
