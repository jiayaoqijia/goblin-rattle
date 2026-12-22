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
        Object::Mach(m) => {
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
            for s in &m.segments {
                same!(
                    s.vmaddr, s.vmsize, s.fileoff, s.filesize, s.maxprot, s.initprot, s.nsects,
                    s.flags
                );
                assert_eq!(s.name, expected.blob());
                assert_eq!(s.data, expected.blob());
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
            assert!(p.directories.iter().all(|v| *v == (0, 0)));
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

fn main() {
    boundaries();
    let data = std::fs::read(std::env::args().nth(1).expect("expected fixture path")).unwrap();
    let mut cases = Expected(&data);
    let mut counts = [0usize; 5];
    while !cases.0.is_empty() {
        let xs = cases.blob();
        let answer = Expected(cases.blob());
        let k = compare(xs, answer, counts.iter().sum());
        if counts[k] < 4 {
            for i in 0..xs.len() {
                let prefix = Object::parse(&xs[..i]);
                if k != 0 {
                    assert!(prefix.is_none(), "unexpected prefix {i} in kind {k}");
                }
            }
        }
        counts[k] += 1;
    }
    assert_eq!(counts, [64, 256, 256, 128, 64]);
    println!(
        "{} passed, 0 failed (upstream archive/ELF/Mach-O/PE/fat {:?})",
        counts.iter().sum::<usize>(),
        counts
    );
}
