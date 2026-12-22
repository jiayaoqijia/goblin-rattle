// SPDX-License-Identifier: GPL-3.0-only
//! Tested format selection, indexing and field assembly over proved record readers.
//! All inputs remain inert byte slices. No loading, linking, or filesystem extraction.
use bin_span::{first, span};
use std::collections::BTreeMap;

const MAX_RECORDS: usize = 65_535;
const MAX_NAME: usize = 4096;

fn records(xs: &[u8], start: usize, count: u32, stride: u32) -> Option<&[u8]> {
    span(
        xs,
        start,
        format_view::table(start, count, stride, xs.len())?,
    )
}

fn text(xs: &[u8]) -> Option<&str> {
    if xs.len() > MAX_NAME || xs.contains(&0) {
        return None;
    }
    std::str::from_utf8(xs).ok()
}

fn terminated(xs: &[u8], sep: u8) -> Option<&[u8]> {
    let n = first(&xs[..xs.len().min(MAX_NAME + 1)], sep);
    if n > MAX_NAME || n == xs.len() {
        return None;
    }
    xs.get(..n)
}

#[derive(Debug)]
pub struct Member<'a> {
    pub header_offset: usize,
    pub offset: usize,
    pub data: &'a [u8],
    raw: &'a str,
    name: &'a str,
}

impl<'a> Member<'a> {
    pub fn raw_name(&self) -> &'a str {
        self.raw
    }
    pub fn extended_name(&self) -> &'a str {
        self.name
    }
    pub fn size(&self) -> usize {
        self.data.len()
    }
}

#[derive(Debug)]
pub struct Archive<'a> {
    entries: Vec<Member<'a>>,
    named: BTreeMap<&'a str, usize>,
    symbols: BTreeMap<&'a str, usize>,
}

impl<'a> Archive<'a> {
    /// Traditional, GNU/SysV and embedded BSD names. At most one 32-bit SysV index.
    pub fn parse(xs: &'a [u8]) -> Option<Self> {
        if format_view::identify(xs)?.0 != 1 {
            return None;
        }
        let mut table = None;
        let mut index = None;
        let mut entries = Vec::new();
        let mut named = BTreeMap::new();
        let mut symbols = BTreeMap::new();
        let mut pos = 8;
        while pos < xs.len() {
            let rest = xs.get(pos..)?;
            let (n, next) = ar_frame::member(rest)?;
            let raw = text(span(rest, 0, 16)?)?;
            let short = raw.trim_end_matches(' ');
            let body = span(rest, 60, n)?;
            match short {
                "/" if index.is_none() => index = Some(body),
                "//" if table.is_none() && !body.is_empty() => table = Some(body),
                "/" | "//" | "/SYM64/" => return None,
                _ => {
                    if entries.len() == MAX_RECORDS {
                        return None;
                    }
                    let (name, skip) = if let Some(count) = short.strip_prefix("#1/") {
                        let k = ar_frame::decimal(count.as_bytes())?;
                        if k == 0 || k > MAX_NAME || k >= n {
                            return None;
                        }
                        let name = std::str::from_utf8(span(body, 0, k)?)
                            .ok()?
                            .trim_end_matches('\0');
                        (name, k)
                    } else {
                        (short.trim_end_matches('/'), 0)
                    };
                    if name.is_empty()
                        || name.contains('\0')
                        || matches!(
                            name,
                            "__.SYMDEF"
                                | "__.SYMDEF SORTED"
                                | "__.SYMDEF_64"
                                | "__.SYMDEF_64 SORTED"
                        )
                    {
                        return None;
                    }
                    entries.push(Member {
                        header_offset: pos,
                        offset: pos + 60 + skip,
                        raw,
                        name,
                        data: body.get(skip..)?,
                    });
                }
            }
            pos += next;
        }
        for (i, entry) in entries.iter_mut().enumerate() {
            if let Some(offset) = entry.raw.trim_end_matches(' ').strip_prefix('/') {
                let off = ar_frame::decimal(offset.as_bytes())?;
                let names = table?;
                if off > 0 && *names.get(off - 1)? != b'\n' {
                    return None;
                }
                let name = text(terminated(names.get(off..)?, b'\n')?)?.trim_end_matches('/');
                if name.is_empty() {
                    return None;
                }
                entry.name = name;
            }
            named.insert(entry.name, i);
        }
        if let Some(data) = index {
            let count = u32::from_be_bytes(span(data, 0, 4)?.try_into().ok()?) as usize;
            if count > MAX_RECORDS {
                return None;
            }
            let offsets = records(data, 4, count as u32, 4)?;
            let mut rest = data.get(4 + count * 4..)?;
            for word in offsets.chunks_exact(4) {
                let off = u32::from_be_bytes(word.try_into().ok()?) as usize;
                let i = entries
                    .binary_search_by_key(&off, |m| m.header_offset)
                    .ok()?;
                let name = text(terminated(rest, 0)?)?;
                if name.is_empty() {
                    return None;
                }
                symbols.insert(name, i);
                rest = rest.get(name.len() + 1..)?;
            }
            if rest.iter().any(|&b| b != 0) {
                return None;
            }
        }
        Some(Self {
            entries,
            named,
            symbols,
        })
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }
    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
    pub fn get_at(&self, i: usize) -> Option<&Member<'a>> {
        self.entries.get(i)
    }
    pub fn get(&self, name: &str) -> Option<&Member<'a>> {
        self.get_at(*self.named.get(name)?)
    }
    pub fn extract(&self, name: &str) -> Option<&'a [u8]> {
        Some(self.get(name)?.data)
    }
    pub fn members(&self) -> Vec<&'a str> {
        self.named.keys().copied().collect()
    }
    pub fn member_of_symbol(&self, name: &str) -> Option<&'a str> {
        Some(self.get_at(*self.symbols.get(name)?)?.name)
    }
}

fn mapped(
    xs: &[u8],
    addr: u64,
    len: usize,
    base: u64,
    extent: u64,
    start: u64,
    size: u64,
) -> Option<&[u8]> {
    let i = file_map::offset(addr, len, base, extent, start, size, xs.len())?;
    span(xs, i, len)
}

fn field_name(xs: &[u8]) -> &[u8] {
    &xs[..first(xs, 0)]
}

#[derive(Debug)]
pub struct ProgramHeader<'a> {
    pub p_type: u32,
    pub p_flags: u32,
    pub p_offset: u64,
    pub p_vaddr: u64,
    pub p_paddr: u64,
    pub p_filesz: u64,
    pub p_memsz: u64,
    pub p_align: u64,
    pub data: &'a [u8],
}

#[derive(Debug)]
pub struct Elf<'a> {
    pub is_64: bool,
    pub little_endian: bool,
    pub e_type: u16,
    pub e_machine: u16,
    pub entry: u64,
    pub e_flags: u32,
    pub program_headers: Vec<ProgramHeader<'a>>,
    pub interpreter: Option<&'a str>,
    file: &'a [u8],
}

impl<'a> Elf<'a> {
    pub fn parse(xs: &'a [u8]) -> Option<Self> {
        let (kind, big, wide) = format_view::identify(xs)?;
        if kind != 2 {
            return None;
        }
        let (e_type, e_machine, entry, off, stride, count, e_flags) =
            elf_meta::header(xs, big, wide)?;
        let size = if wide { 56 } else { 32 };
        let mut program_headers = Vec::new();
        let mut interpreter = None;
        if count > 0 {
            if count == 0xffff || stride as usize != size || off == 0 {
                return None;
            }
            let table = records(xs, off as usize, count as u32, stride as u32)?;
            for ph in table.chunks_exact(size) {
                let (p_type, p_flags, p_offset, p_vaddr, p_paddr, p_filesz, p_memsz, p_align) =
                    elf_meta::program(ph, big, wide)?;
                if p_type == 1 && p_filesz > p_memsz {
                    return None;
                }
                let data = if p_type == 0 || p_filesz == 0 {
                    &xs[..0]
                } else {
                    span(xs, p_offset as usize, p_filesz as usize)?
                };
                if p_type == 3 {
                    if interpreter.is_some() {
                        return None;
                    }
                    interpreter = Some(text(data.strip_suffix(&[0])?)?);
                }
                program_headers.push(ProgramHeader {
                    p_type,
                    p_flags,
                    p_offset,
                    p_vaddr,
                    p_paddr,
                    p_filesz,
                    p_memsz,
                    p_align,
                    data,
                });
            }
        }
        Some(Self {
            is_64: wide,
            little_endian: !big,
            e_type,
            e_machine,
            entry,
            e_flags,
            program_headers,
            interpreter,
            file: xs,
        })
    }

    /// First PT_LOAD covering the complete request with file bytes.
    pub fn at_vaddr(&self, addr: u64, len: usize) -> Option<&'a [u8]> {
        self.program_headers
            .iter()
            .filter(|p| p.p_type == 1)
            .find_map(|p| {
                mapped(
                    self.file, addr, len, p.p_vaddr, p.p_memsz, p.p_offset, p.p_filesz,
                )
            })
    }
}

#[derive(Debug)]
pub struct Segment<'a> {
    pub name: &'a [u8],
    pub vmaddr: u64,
    pub vmsize: u64,
    pub fileoff: u64,
    pub filesize: u64,
    pub maxprot: u32,
    pub initprot: u32,
    pub nsects: u32,
    pub flags: u32,
    pub data: &'a [u8],
}

#[derive(Debug)]
pub struct LoadCommand<'a> {
    pub cmd: u32,
    pub bytes: &'a [u8],
}

#[derive(Debug)]
pub struct MachO<'a> {
    pub is_64: bool,
    pub little_endian: bool,
    pub cputype: u32,
    pub cpusubtype: u32,
    pub filetype: u32,
    pub flags: u32,
    pub load_commands: Vec<LoadCommand<'a>>,
    pub segments: Vec<Segment<'a>>,
    file: &'a [u8],
}

impl<'a> MachO<'a> {
    pub fn parse(xs: &'a [u8]) -> Option<Self> {
        let (kind, big, wide) = format_view::identify(xs)?;
        if kind != 3 {
            return None;
        }
        let (cputype, cpusubtype, filetype, count, size, flags) = mach_meta::header(xs, big, wide)?;
        if count as usize > MAX_RECORDS || count > size / 8 {
            return None;
        }
        let mut region = span(xs, if wide { 32 } else { 28 }, size as usize)?;
        let mut load_commands = Vec::new();
        let mut segments = Vec::new();
        for _ in 0..count {
            let (cmd, n) = mach_meta::command(region, big)?;
            if n % (if wide { 8 } else { 4 }) != 0 {
                return None;
            }
            let bytes = span(region, 0, n)?;
            if cmd == 1 || cmd == 25 {
                if (cmd == 25) != wide {
                    return None;
                }
                let (vmaddr, vmsize, fileoff, filesize, maxprot, initprot, nsects, flags) =
                    mach_meta::segment(bytes, big, wide)?;
                let required = if wide {
                    72 + nsects as usize * 80
                } else {
                    56 + nsects as usize * 68
                };
                if required > n {
                    return None;
                }
                let name = field_name(span(bytes, 8, 16)?);
                let data = if filesize == 0 {
                    &xs[..0]
                } else {
                    span(xs, fileoff as usize, filesize as usize)?
                };
                segments.push(Segment {
                    name,
                    vmaddr,
                    vmsize,
                    fileoff,
                    filesize,
                    maxprot,
                    initprot,
                    nsects,
                    flags,
                    data,
                });
            }
            load_commands.push(LoadCommand { cmd, bytes });
            region = region.get(n..)?;
        }
        if !region.is_empty() {
            return None;
        }
        Some(Self {
            is_64: wide,
            little_endian: !big,
            cputype,
            cpusubtype,
            filetype,
            flags,
            load_commands,
            segments,
            file: xs,
        })
    }

    /// SG_HIGHVM places the file bytes at the high end of the virtual range.
    pub fn at_vmaddr(&self, addr: u64, len: usize) -> Option<&'a [u8]> {
        self.segments.iter().find_map(|s| {
            let shift = if s.flags & 1 == 1 {
                s.vmsize.checked_sub(s.filesize)?
            } else {
                0
            };
            mapped(
                self.file,
                addr,
                len,
                s.vmaddr.checked_add(shift)?,
                s.vmsize - shift,
                s.fileoff,
                s.filesize,
            )
        })
    }
}

#[derive(Debug)]
pub struct Section<'a> {
    pub name: &'a [u8],
    pub virtual_size: u32,
    pub virtual_address: u32,
    pub size_of_raw_data: u32,
    pub pointer_to_raw_data: u32,
    pub characteristics: u32,
    pub data: &'a [u8],
}

#[derive(Debug)]
pub struct PE<'a> {
    pub machine: u16,
    pub time_date_stamp: u32,
    pub characteristics: u16,
    pub is_lib: bool,
    pub is_64: bool,
    pub entry: u32,
    pub image_base: u64,
    pub section_alignment: u32,
    pub file_alignment: u32,
    pub size_of_image: u32,
    pub size_of_headers: u32,
    pub directories: Vec<(u32, u32)>,
    pub sections: Vec<Section<'a>>,
    file: &'a [u8],
}

impl<'a> PE<'a> {
    pub fn parse(xs: &'a [u8]) -> Option<Self> {
        if format_view::identify(xs)?.0 != 4 {
            return None;
        }
        let offset = u32::from_le_bytes(span(xs, 60, 4)?.try_into().ok()?) as usize;
        if offset < 64 {
            return None;
        }
        let h = xs.get(offset..)?;
        let (machine, num, time_date_stamp, sz, characteristics) = pe_meta::coff(h)?;
        let opt = span(h, 24, sz as usize)?;
        let (
            is_64,
            entry,
            image_base,
            section_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            count,
        ) = pe_meta::optional(opt)?;
        if count > 16 {
            return None;
        }
        let mut directories = Vec::new();
        for pair in records(opt, if is_64 { 112 } else { 96 }, count, 8)?.chunks_exact(8) {
            directories.push((
                u32::from_le_bytes(pair[..4].try_into().ok()?),
                u32::from_le_bytes(pair[4..].try_into().ok()?),
            ));
        }
        let mut sections = Vec::new();
        for raw in records(h, 24 + sz as usize, num as u32, 40)?.chunks_exact(40) {
            let name = field_name(&raw[..8]);
            let (
                virtual_size,
                virtual_address,
                size_of_raw_data,
                pointer_to_raw_data,
                characteristics,
            ) = pe_meta::section(raw)?;
            let data = if size_of_raw_data == 0 {
                &xs[..0]
            } else {
                span(xs, pointer_to_raw_data as usize, size_of_raw_data as usize)?
            };
            sections.push(Section {
                name,
                virtual_size,
                virtual_address,
                size_of_raw_data,
                pointer_to_raw_data,
                characteristics,
                data,
            });
        }
        Some(Self {
            machine,
            time_date_stamp,
            characteristics,
            is_lib: characteristics & 0x2000 != 0,
            is_64,
            entry,
            image_base,
            section_alignment,
            file_alignment,
            size_of_image,
            size_of_headers,
            directories,
            sections,
            file: xs,
        })
    }

    /// Map a complete file-backed range in one section. Excludes headers and raw tail padding.
    pub fn at_rva(&self, rva: u32, len: usize) -> Option<&'a [u8]> {
        if len > (1usize << 32) - rva as usize {
            return None;
        }
        self.sections.iter().find_map(|s| {
            let extent = if s.virtual_size != 0 {
                s.virtual_size
            } else {
                s.size_of_raw_data
            };
            mapped(
                self.file,
                rva as u64,
                len,
                s.virtual_address as u64,
                extent as u64,
                s.pointer_to_raw_data as u64,
                s.size_of_raw_data as u64,
            )
        })
    }
}

#[derive(Debug)]
pub struct FatArch<'a> {
    pub cputype: u32,
    pub cpusubtype: u32,
    pub offset: u32,
    pub size: u32,
    pub align: u32,
    pub data: &'a [u8],
}

/// Classic Mach-O universal container. Payloads are inspected lazily, one level deep.
#[derive(Debug)]
pub struct MultiArch<'a> {
    pub arches: Vec<FatArch<'a>>,
}

#[derive(Debug)]
pub enum SingleArch<'a> {
    MachO(MachO<'a>),
    Archive(Archive<'a>),
}

impl<'a> MultiArch<'a> {
    pub fn parse(xs: &'a [u8]) -> Option<Self> {
        if format_view::identify(xs)?.0 != 5 {
            return None;
        }
        let count = u32::from_be_bytes(span(xs, 4, 4)?.try_into().ok()?);
        if count as usize > MAX_RECORDS {
            return None;
        }
        let mut arches = Vec::new();
        let table = records(xs, 8, count, 20)?;
        for record in table.chunks_exact(20) {
            let (cputype, cpusubtype, offset, size, align) = format_view::arch(record)?;
            if (offset as usize) < 8 + table.len() || align > 31 || offset % (1u32 << align) != 0 {
                return None;
            }
            let data = span(xs, offset as usize, size as usize)?;
            arches.push(FatArch {
                cputype,
                cpusubtype,
                offset,
                size,
                align,
                data,
            });
        }
        Some(Self { arches })
    }

    pub fn get(&self, index: usize) -> Option<SingleArch<'a>> {
        let xs = self.arches.get(index)?.data;
        match format_view::identify(xs)?.0 {
            1 => Archive::parse(xs).map(SingleArch::Archive),
            3 => MachO::parse(xs).map(SingleArch::MachO),
            _ => None,
        }
    }
}

#[derive(Debug)]
pub enum Object<'a> {
    Archive(Archive<'a>),
    Elf(Elf<'a>),
    Mach(MachO<'a>),
    Fat(MultiArch<'a>),
    PE(PE<'a>),
}

impl<'a> Object<'a> {
    /// Supported formats only. Shorter archives can be parsed by Archive::parse.
    pub fn parse(xs: &'a [u8]) -> Option<Self> {
        if xs.len() < 16 {
            return None;
        }
        match format_view::identify(xs)?.0 {
            1 => Archive::parse(xs).map(Self::Archive),
            2 => Elf::parse(xs).map(Self::Elf),
            3 => MachO::parse(xs).map(Self::Mach),
            4 => PE::parse(xs).map(Self::PE),
            5 => MultiArch::parse(xs).map(Self::Fat),
            _ => None,
        }
    }
}
