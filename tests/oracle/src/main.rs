// SPDX-License-Identifier: GPL-3.0-only
//! Generate framed expected metadata from the pinned upstream parser.
//! All input bytes are synthesized in memory. No host object files are used.
use goblin::{mach::Mach, Object};
use std::io::{self, Write};

fn blob(out: &mut Vec<u8>, data: &[u8]) {
    out.extend((data.len() as u64).to_le_bytes());
    out.extend(data);
}

fn describe(data: &[u8]) -> Vec<u8> {
    let mut o = Vec::new();
    macro_rules! fields {
        ($($v:expr),+) => {$(o.extend(($v as u64).to_le_bytes());)+}
    }
    match Object::parse(data).expect("fixture accepted by upstream") {
        Object::Archive(a) => {
            fields!(1, a.len());
            for i in 0..a.len() {
                let m = a.get_at(i).unwrap();
                fields!(m.header_offset, m.offset, m.size());
                blob(&mut o, m.extended_name().as_bytes());
                blob(&mut o, m.raw_name().as_bytes());
                blob(
                    &mut o,
                    &data[m.offset as usize..m.offset as usize + m.size()],
                );
            }
            fields!(a.members().len());
            for name in a.members() {
                blob(&mut o, name.as_bytes());
                blob(&mut o, a.extract(name, data).unwrap());
            }
            for symbol in ["alpha", "absent", "omega"] {
                blob(&mut o, a.member_of_symbol(symbol).unwrap_or("").as_bytes());
            }
        }
        Object::Elf(e) => {
            fields!(
                2,
                e.is_64,
                e.little_endian,
                e.header.e_type,
                e.header.e_machine,
                e.entry,
                e.header.e_flags,
                e.program_headers.len()
            );
            blob(&mut o, e.interpreter.unwrap_or("").as_bytes());
            fields!(e.section_headers.len(), e.syms.len());
            for h in &e.section_headers {
                fields!(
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
                blob(&mut o, e.shdr_strtab.get_at(h.sh_name).unwrap().as_bytes());
                if h.sh_type != 0 {
                    if let Some(r) = h.file_range() {
                        blob(&mut o, &data[r]);
                    }
                }
            }
            for sym in e.syms.iter() {
                fields!(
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
                blob(&mut o, e.strtab.get_at(sym.st_name).unwrap().as_bytes());
            }
            for p in e.program_headers {
                fields!(
                    p.p_type, p.p_flags, p.p_offset, p.p_vaddr, p.p_paddr, p.p_filesz, p.p_memsz,
                    p.p_align
                );
                blob(
                    &mut o,
                    &data[p.p_offset as usize..(p.p_offset + p.p_filesz) as usize],
                );
            }
        }
        Object::Mach(Mach::Binary(m)) => {
            let h = &m.header;
            fields!(
                3,
                m.is_64,
                m.little_endian,
                h.cputype,
                h.cpusubtype,
                h.filetype,
                h.flags,
                h.ncmds,
                h.sizeofcmds
            );
            for c in m.load_commands {
                fields!(c.command.cmd(), c.command.cmdsize());
            }
            fields!(m.segments.len());
            for s in &m.segments {
                fields!(
                    s.vmaddr, s.vmsize, s.fileoff, s.filesize, s.maxprot, s.initprot, s.nsects,
                    s.flags
                );
                blob(&mut o, s.name().unwrap().as_bytes());
                blob(&mut o, s.data);
                for (section, bytes) in s.sections().unwrap() {
                    blob(&mut o, &section.sectname);
                    blob(&mut o, &section.segname);
                    blob(&mut o, section.name().unwrap().as_bytes());
                    blob(&mut o, section.segname().unwrap().as_bytes());
                    fields!(
                        section.addr,
                        section.size,
                        section.offset,
                        section.align,
                        section.reloff,
                        section.nreloc,
                        section.flags
                    );
                    blob(&mut o, bytes);
                }
            }
        }
        Object::Mach(Mach::Fat(f)) => {
            fields!(5, f.narches);
            for (idx, arch) in f.arches().unwrap().iter().enumerate() {
                fields!(
                    arch.cputype,
                    arch.cpusubtype,
                    arch.offset,
                    arch.size,
                    arch.align
                );
                blob(&mut o, arch.slice(data));
                match f.get(idx).unwrap() {
                    goblin::mach::SingleArch::MachO(m) => {
                        fields!(3, m.header.cputype, m.segments.len());
                    }
                    goblin::mach::SingleArch::Archive(a) => {
                        fields!(1, a.len());
                    }
                }
            }
        }
        Object::PE(p) => {
            let c = p.header.coff_header;
            let opt = p.header.optional_header.unwrap();
            let w = opt.windows_fields;
            fields!(
                4,
                c.machine,
                c.time_date_stamp,
                c.characteristics,
                p.is_lib,
                p.is_64,
                p.entry,
                p.image_base,
                w.section_alignment,
                w.file_alignment,
                w.size_of_image,
                w.size_of_headers,
                w.number_of_rva_and_sizes,
                p.sections.len()
            );
            for dir in opt
                .data_directories
                .data_directories
                .iter()
                .take(w.number_of_rva_and_sizes as usize)
            {
                let d = dir.map(|(_, pair)| pair).unwrap_or_default();
                fields!(d.virtual_address, d.size);
            }
            for s in p.sections {
                fields!(
                    s.virtual_size,
                    s.virtual_address,
                    s.size_of_raw_data,
                    s.pointer_to_raw_data,
                    s.characteristics
                );
                blob(&mut o, s.name().unwrap().as_bytes());
                let i = s.pointer_to_raw_data as usize;
                blob(&mut o, &data[i..i + s.size_of_raw_data as usize]);
            }
        }
        _ => panic!("unexpected upstream object format"),
    }
    o
}

fn ar_member(buf: &mut Vec<u8>, name: &str, body: &[u8]) {
    let h = format!(
        "{:<16}{:<12}{:<6}{:<6}{:<8}{:<10}\x60\n",
        name,
        0,
        0,
        0,
        100644,
        body.len()
    );
    assert_eq!(h.len(), 60);
    buf.extend(h.as_bytes());
    buf.extend(body);
    if body.len() % 2 == 1 {
        buf.push(b'\n');
    }
}

fn archive(i: u64) -> Vec<u8> {
    let mut data = b"!<arch>\n".to_vec();
    let body: Vec<_> = (0..i).map(|j| j as u8 ^ 0x37).collect();
    let mut index = vec![0, 0, 0, 2];
    index.extend([0; 8]);
    index.extend(b"alpha\0omega\0");
    ar_member(&mut data, "/", &index);
    let first = b"first name longer than sixteen.o/\n";
    let mut table = first.to_vec();
    table.extend(b"second longer than sixteen.o/\n");
    ar_member(&mut data, "//", &table);
    ar_member(&mut data, "short.o/", &body);
    let alpha = data.len() as u32;
    ar_member(&mut data, "/0", b"gnu member");
    ar_member(&mut data, &format!("/{}", first.len()), &body);
    let mut bsd = b"an embedded file name.o\0\0".to_vec();
    let size = bsd.len();
    bsd.extend(b"embedded body");
    bsd.extend(&body);
    let omega = data.len() as u32;
    ar_member(&mut data, &format!("#1/{size}"), &bsd);
    ar_member(&mut data, "short.o/", b"last occurrence");
    ar_member(&mut data, "empty.o/", &[]);
    data[72..76].copy_from_slice(&alpha.to_be_bytes());
    data[76..80].copy_from_slice(&omega.to_be_bytes());
    data
}

struct Fields {
    data: Vec<u8>,
    big: bool,
}
impl Fields {
    fn put(&mut self, off: usize, width: usize, n: u64) {
        let s = &mut self.data[off..off + width];
        s.copy_from_slice(&n.to_le_bytes()[..width]);
        if self.big {
            s.reverse();
        }
    }
}

fn elf(wide: bool, big: bool, i: u64) -> Vec<u8> {
    let (h, p, w) = if wide { (64, 56, 8) } else { (52, 32, 4) };
    let payload = h + p * 2;
    let mut f = Fields {
        data: vec![0; payload],
        big,
    };
    f.data[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    f.data[4] += wide as u8;
    f.data[5] += big as u8;
    let addr = (if wide { 0x1234567800000000 } else { 0x23400000 }) + i * 4096;
    f.put(16, 2, 2 + i % 2);
    f.put(18, 2, if wide { 183 } else { 40 });
    f.put(20, 4, 1);
    f.put(24, w, addr + i % 13);
    f.put(24 + w, w, h as u64);
    f.put(h - 16, 4, 0x1010 + i);
    f.put(h - 12, 2, h as u64);
    f.put(h - 10, 2, p as u64);
    f.put(h - 8, 2, 2);
    f.put(h - 6, 2, if wide { 64 } else { 40 });
    let marker = b"metadata-only\0";
    for j in 0..2 {
        let at = h + p * j;
        f.put(at, 4, if j == 0 { 1 } else { 3 });
        f.put(at + if wide { 4 } else { 24 }, 4, 4);
        let a = at + w;
        for (k, v) in [
            payload as u64,
            addr,
            addr + 0x200,
            marker.len() as u64,
            marker.len() as u64 + i,
        ]
        .into_iter()
        .enumerate()
        {
            f.put(a + w * k, w, v);
        }
        f.put(at + p - w, w, 1);
    }
    f.data.extend(marker);
    f.data
}

fn mach(wide: bool, big: bool, i: u64) -> Vec<u8> {
    let (h, p, w) = if wide { (32, 72, 8) } else { (28, 56, 4) };
    let payload = h + p * 2;
    let mut f = Fields {
        data: vec![0; payload],
        big,
    };
    f.put(0, 4, 0xfeedface + wide as u64);
    f.put(4, 4, if wide { 0x01000007 } else { 7 });
    f.put(8, 4, 3);
    f.put(12, 4, 1);
    f.put(16, 4, 2);
    f.put(20, 4, p as u64 * 2);
    f.put(24, 4, 0x2000 + i);
    for j in 0..2 {
        let at = h + j * p;
        f.put(at, 4, if wide { 25 } else { 1 });
        f.put(at + 4, 4, p as u64);
        f.data[at + 8..at + 14].copy_from_slice(if j == 0 { b"__DATA" } else { b"__ZERO" });
        let a = (if wide { 0x1_0000_0000 } else { 0x2000 }) + i * 4096 + j as u64 * 1024;
        let sz = if j == 0 { 8 } else { 0 };
        for (k, v) in [a, 128, payload as u64, sz].into_iter().enumerate() {
            f.put(at + 24 + w * k, w, v);
        }
        f.put(at + p - 16, 4, 3);
        f.put(at + p - 12, 4, 1);
        f.put(at + p - 4, 4, i % 2);
    }
    f.data.extend(b"abcdefgh");
    f.data
}

fn pe(wide: bool, i: u64) -> Vec<u8> {
    let mut f = Fields {
        data: vec![0; 1024],
        big: false,
    };
    let coff = 128;
    let opt = coff + 24;
    let sz = if wide { 240 } else { 224 };
    let s = opt + sz;
    f.data[..2].copy_from_slice(b"MZ");
    f.put(60, 4, coff as u64);
    f.put(coff, 4, 0x4550);
    f.put(coff + 4, 2, if wide { 0x8664 } else { 0x14c });
    f.put(coff + 6, 2, 2);
    f.put(coff + 8, 4, i * 0x1010);
    f.put(coff + 20, 2, sz as u64);
    f.put(coff + 22, 2, 2 + 0x2000 * (i % 2));
    f.put(opt, 2, if wide { 0x20b } else { 0x10b });
    f.put(opt + 16, 4, 4096 + i);
    if wide {
        f.put(opt + 24, 8, 0x140000000);
    } else {
        f.put(opt + 28, 4, 0x400000);
    }
    f.put(opt + 32, 4, 4096);
    f.put(opt + 36, 4, 512);
    f.put(opt + 56, 4, 12288);
    f.put(opt + 60, 4, 512);
    if i % 3 != 0 {
        f.put(s - 132, 4, 16);
        f.put(s - 128 + 7 * 8, 4, 0x1020 + i);
        f.put(s - 128 + 7 * 8 + 4, 4, 11);
        f.put(s - 128 + 12 * 8, 4, 0x1080 + i);
        f.put(s - 128 + 12 * 8 + 4, 4, 24);
    }
    f.data[s..s + 5].copy_from_slice(b".data");
    f.put(s + 8, 4, 256 + i);
    f.put(s + 12, 4, 4096);
    f.put(s + 16, 4, 512);
    f.put(s + 20, 4, 512);
    f.put(s + 36, 4, 0x40000040);
    f.data[s + 40..s + 44].copy_from_slice(b".bss");
    f.put(s + 48, 4, 256);
    f.put(s + 52, 4, 8192);
    f.put(s + 76, 4, 0xc0000080);
    f.data[512..].fill(i as u8);
    f.data
}

fn fat(i: u64) -> Vec<u8> {
    let mut f = Fields {
        data: vec![0; 48],
        big: true,
    };
    f.put(0, 4, 0xcafebabe);
    f.put(4, 4, 2);
    for (j, bytes) in [
        mach(false, i % 2 == 0, i),
        if i % 2 == 0 {
            archive(i)
        } else {
            mach(true, false, i)
        },
    ]
    .into_iter()
    .enumerate()
    {
        let at = 8 + j * 20;
        f.put(at, 4, if j == 0 { 7 } else { 0x01000007 });
        f.put(at + 4, 4, 3);
        f.put(at + 8, 4, f.data.len() as u64);
        f.put(at + 12, 4, bytes.len() as u64);
        f.put(at + 16, 4, 2);
        f.data.extend(bytes);
    }
    f.data
}

fn relocatable(wide: bool, big: bool, i: u64) -> Vec<u8> {
    let (h, sh, sym, w) = if wide {
        (64, 64, 24, 8)
    } else {
        (52, 40, 16, 4)
    };
    let mut f = Fields {
        data: vec![0; h + sh * 6],
        big,
    };
    f.data[..7].copy_from_slice(b"\x7fELF\x01\x01\x01");
    f.data[4] += wide as u8;
    f.data[5] += big as u8;
    f.put(16, 2, 1);
    f.put(18, 2, if wide { 183 } else { 40 });
    f.put(20, 4, 1);
    f.put(24 + 2 * w, w, h as u64);
    f.put(h - 12, 2, h as u64);
    f.put(h - 6, 2, sh as u64);
    f.put(h - 4, 2, 6);
    f.put(h - 2, 2, if i % 2 == 0 { 5 } else { 65535 });
    if i % 2 != 0 {
        f.put(h + 8 + 4 * w, 4, 5);
    }
    let data = f.data.len();
    f.data.extend(b"inspected only!!");
    let strings = f.data.len();
    f.data.extend(b"\0local_name\0external_name\0weak_name\0");
    let st_len = f.data.len() - strings;
    let shnames = f.data.len();
    f.data
        .extend(b"\0.data\0.bss\0.strtab\0.symtab\0.shstrtab\0");
    let sh_len = f.data.len() - shnames;
    while f.data.len() % 8 != 0 {
        f.data.push(0);
    }
    let syms = f.data.len();
    f.data.resize(syms + sym * 4, 0);
    let high = if wide { 1u64 << 40 } else { 1u64 << 22 };
    for (j, (name, kind, flags, offset, len, link, info, stride)) in [
        (1, 1, 3, data, 16, 0, 0, 0),
        (7, 8, 3, syms, 1000 + i as usize, 0, 0, 0),
        (12, 3, 0, strings, st_len, 0, 0, 0),
        (20, 2, 0, syms, sym * 4, 3, 2, sym),
        (28, 3, 0, shnames, sh_len, 0, 0, 0),
    ]
    .into_iter()
    .enumerate()
    {
        let p = h + sh * (j + 1);
        f.put(p, 4, name);
        f.put(p + 4, 4, kind);
        f.put(p + 8, w, flags);
        f.put(p + 8 + w, w, if kind == 1 { high + i } else { 0 });
        f.put(p + 8 + 2 * w, w, offset as u64);
        f.put(p + 8 + 3 * w, w, len as u64);
        f.put(p + 8 + 4 * w, 4, link);
        f.put(p + 12 + 4 * w, 4, info);
        f.put(p + 16 + 4 * w, w, if kind == 2 { w as u64 } else { 1 });
        f.put(p + 16 + 5 * w, w, stride as u64);
    }
    for (j, (name, info, section, val, size)) in [
        (1, 1, 1, high + i, 5),
        (12, 0x12, 0, 0, 0),
        (26, 0x21, if i % 2 == 0 { 0 } else { 2 }, i % 2, high + 3),
    ]
    .into_iter()
    .enumerate()
    {
        let p = syms + sym * (j + 1);
        f.put(p, 4, name);
        let meta = if wide { p + 4 } else { p + 12 };
        let value = if wide { p + 8 } else { p + 4 };
        f.put(meta, 1, info);
        f.put(meta + 1, 1, i + j as u64);
        f.put(meta + 2, 2, section);
        f.put(value, w, val);
        f.put(value + w, w, size);
    }
    f.data
}

// Native MH_OBJECT sections deliberately include a missing range. Goblin
// returns empty data in that case. We separately check the storage category.
fn sectioned(wide: bool, big: bool, i: u64) -> Vec<u8> {
    let (h, seg, row, w) = if wide {
        (32, 72, 80, 8)
    } else {
        (28, 56, 68, 4)
    };
    let cmd = seg + 3 * row;
    let payload = h + 2 * cmd;
    let mut f = Fields {
        data: vec![0; payload],
        big,
    };
    f.put(0, 4, 0xfeedface + wide as u64);
    f.put(4, 4, if wide { 0x01000007 } else { 7 });
    f.put(8, 4, 3);
    f.put(12, 4, 1);
    f.put(16, 4, 2);
    f.put(20, 4, (2 * cmd) as u64);
    for j in 0..2 {
        let command = h + cmd * j;
        let base = (if wide { 0x1_0000_0000u64 } else { 0x1000 }) + i * 4096 + 1024 * j as u64;
        f.put(command, 4, if wide { 25 } else { 1 });
        f.put(command + 4, 4, cmd as u64);
        if j == 1 {
            f.data[command + 8..command + 14].copy_from_slice(b"__ZERO");
        }
        let filesize = if j == 0 { 24 } else { 0 };
        for (k, n) in [base, 256, payload as u64, filesize]
            .into_iter()
            .enumerate()
        {
            f.put(command + 24 + w * k, w, n);
        }
        f.put(command + seg - 16, 4, 3);
        f.put(command + seg - 12, 4, 1);
        f.put(command + seg - 8, 4, 3);
        for k in 0..3 {
            let ordinal = j * 3 + k;
            let off = command + seg + row * k;
            let name = [
                b"__data".as_slice(),
                b"1234567890abcdef",
                b"__missing",
                b"__bss",
                b"__common",
                b"__thread_bss",
            ][ordinal];
            f.data[off..off + name.len()].copy_from_slice(name);
            f.data[off + 16..off + 22].copy_from_slice(if j == 0 { b"__DATA" } else { b"__ZERO" });
            if k == 0 {
                f.data[off + 15] = 0x7f;
            }
            let m = off + 32 + 2 * w;
            f.put(off + 32, w, base + 32 * k as u64);
            let size = [8, 0, 16, 32, 48, 64][ordinal];
            f.put(
                off + 32 + w,
                w,
                if wide && ordinal == 2 {
                    0x1_0000_0000 + size
                } else {
                    size
                },
            );
            f.put(
                m,
                4,
                if ordinal == 2 {
                    u32::MAX as u64
                } else {
                    payload as u64
                },
            );
            f.put(m + 4, 4, (i + ordinal as u64) % 8);
            f.put(m + 8, 4, if ordinal == 0 { payload as u64 + 8 } else { 0 });
            f.put(m + 12, 4, if ordinal == 0 { 2 } else { 0 });
            let kind = [0, 2, 0, 1, 12, 18][ordinal];
            f.put(m + 16, 4, kind | 0x10000000 | ((i % 16) << 8));
        }
    }
    f.data.extend(b"metadata");
    f.data.extend([0; 16]);
    f.data
}

fn main() {
    let mut out = io::BufWriter::new(io::stdout().lock());
    let mut emit = |xs: Vec<u8>| {
        let result = describe(&xs);
        let mut pair = Vec::new();
        blob(&mut pair, &xs);
        blob(&mut pair, &result);
        out.write_all(&pair).unwrap();
    };
    for i in 0..64 {
        emit(archive(i));
        emit(fat(i));
        for wide in [false, true] {
            for big in [false, true] {
                emit(elf(wide, big, i));
                emit(relocatable(wide, big, i));
                emit(mach(wide, big, i));
                emit(sectioned(wide, big, i));
            }
            emit(pe(wide, i));
        }
    }
    out.flush().unwrap();
}
