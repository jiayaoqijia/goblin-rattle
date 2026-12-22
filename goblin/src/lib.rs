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
                        || (skip > 0
                            && matches!(
                                name,
                                "__.SYMDEF"
                                    | "__.SYMDEF SORTED"
                                    | "__.SYMDEF_64"
                                    | "__.SYMDEF_64 SORTED"
                            ))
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
        Some(self.symbol_member(name)?.name)
    }

    /// Follow a SysV symbol directly to its indexed member despite duplicate names.
    pub fn symbol_member(&self, name: &str) -> Option<&Member<'a>> {
        self.get_at(*self.symbols.get(name)?)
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
    section_tables: Vec<&'a [u8]>,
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
        let mut section_tables = Vec::new();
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
                let (start, stride) = if wide { (72, 80) } else { (56, 68) };
                section_tables.push(records(bytes, start, nsects, stride)?);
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
            section_tables,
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

/// Data backing as declared by a native Mach-O section. Keep an empty
/// file slice distinct from zero-fill or an unavailable byte range.
#[derive(Debug, Clone, Copy, Eq, PartialEq)]
pub enum MachData<'a> {
    File(&'a [u8]),
    ZeroFill,
    Truncated,
}

/// Original fixed-width fields and normalized metadata within one segment.
#[derive(Debug)]
pub struct MachSection<'a> {
    pub sectname: &'a [u8],
    pub segname: &'a [u8],
    pub addr: u64,
    pub size: u64,
    pub offset: u32,
    pub align: u32,
    pub reloff: u32,
    pub nreloc: u32,
    pub flags: u32,
    pub data: MachData<'a>,
    pub relocation_bytes: Option<&'a [u8]>,
    names: (&'a [u8], &'a [u8]),
}

impl<'a> MachSection<'a> {
    pub fn name(&self) -> Option<&'a str> {
        std::str::from_utf8(self.names.0).ok()
    }
    pub fn segname(&self) -> Option<&'a str> {
        std::str::from_utf8(self.names.1).ok()
    }
    pub fn section_type(&self) -> u8 {
        mach_sections::attributes(self.flags).0
    }
    pub fn attributes(&self) -> u32 {
        mach_sections::attributes(self.flags).1
    }
    pub fn is_zero_fill(&self) -> bool {
        mach_sections::attributes(self.flags).2
    }
}

impl<'a> MachO<'a> {
    /// Read sections for one segment, by segment order rather than command index.
    /// Names belong to the section record itself, even if the segment is unnamed.
    /// A missing section body never falls back to adjacent data.
    pub fn sections(&self, index: usize) -> Option<Vec<MachSection<'a>>> {
        let rows = *self.section_tables.get(index)?;
        let (_, big, wide) = format_view::identify(self.file)?;
        let stride = if wide { 80 } else { 68 };
        if rows.len() / stride > MAX_RECORDS {
            return None;
        }
        let mut out = Vec::new();
        for row in rows.chunks_exact(stride) {
            let (name_len, seg_len) = mach_sections::names(row)?;
            let sectname = span(row, 0, 16)?;
            let segname = span(row, 16, 16)?;
            let names = (sectname.get(..name_len)?, segname.get(..seg_len)?);
            let (addr, size, offset, align, reloff, nreloc, flags) =
                mach_sections::fields(row, big, wide)?;
            let data = match mach_sections::storage(flags, offset, size, self.file.len()) {
                0 => MachData::File(span(self.file, offset as usize, size as usize)?),
                1 => MachData::ZeroFill,
                _ => MachData::Truncated,
            };
            let relocation_bytes = if nreloc == 0 {
                Some(&self.file[..0])
            } else {
                records(self.file, reloff as usize, nreloc, 8)
            };
            out.push(MachSection {
                sectname,
                segname,
                addr,
                size,
                offset,
                align,
                reloff,
                nreloc,
                flags,
                data,
                relocation_bytes,
                names,
            });
        }
        Some(out)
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
        if rva < self.size_of_headers || len > (1usize << 32) - rva as usize {
            return None;
        }
        self.sections.iter().find_map(|s| {
            let extent = if s.virtual_size != 0 {
                s.virtual_size
            } else {
                s.size_of_raw_data
            };
            let offset = file_map::offset(
                rva as u64,
                len,
                s.virtual_address as u64,
                extent as u64,
                s.pointer_to_raw_data as u64,
                s.size_of_raw_data as u64,
                self.file.len(),
            )?;
            if offset < self.size_of_headers as usize {
                return None;
            }
            span(self.file, offset, len)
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
        if xs.len() < 16 {
            return None;
        }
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

/// Native ELF sections and the last static symbol table. Lookup is explicit
/// and independent from the program-header reader in Elf::parse.
#[derive(Debug)]
pub struct ElfTables<'a> {
    pub section_headers: Vec<SectionHeader<'a>>,
    pub syms: Vec<Sym<'a>>,
}

#[derive(Debug)]
pub struct SectionHeader<'a> {
    pub name: &'a str,
    pub sh_name: u32,
    pub sh_type: u32,
    pub sh_flags: u64,
    pub sh_addr: u64,
    pub sh_offset: u64,
    pub sh_size: u64,
    pub sh_link: u32,
    pub sh_info: u32,
    pub sh_addralign: u64,
    pub sh_entsize: u64,
    /// None for SHT_NULL and SHT_NOBITS.
    pub data: Option<&'a [u8]>,
}

#[derive(Debug)]
pub struct Sym<'a> {
    pub name: &'a str,
    pub st_name: u32,
    pub st_info: u8,
    pub st_other: u8,
    pub st_shndx: u16,
    pub st_value: u64,
    pub st_size: u64,
}

impl Sym<'_> {
    fn attributes(&self) -> (u8, u8, u8, bool, bool) {
        elf_tables::attributes(self.st_info, self.st_other, self.st_value)
    }
    pub fn st_bind(&self) -> u8 {
        self.attributes().0
    }
    pub fn st_type(&self) -> u8 {
        self.attributes().1
    }
    pub fn st_visibility(&self) -> u8 {
        self.attributes().2
    }
    pub fn is_function(&self) -> bool {
        self.attributes().3
    }
    /// Upstream Sym's binding-and-zero-value heuristic, independent of st_shndx.
    pub fn is_import(&self) -> bool {
        self.attributes().4
    }
}

fn strings<'a>(headers: &[SectionHeader<'a>], index: u32) -> Option<&'a [u8]> {
    let h = headers.get(index as usize)?;
    if h.sh_type != 3 {
        return None;
    }
    let data = h.data?;
    if !data.is_empty() && (data.first() != Some(&0) || data.last() != Some(&0)) {
        return None;
    }
    Some(data)
}

fn name_at(data: &[u8], offset: u32) -> Option<&str> {
    if offset == 0 {
        return Some("");
    }
    let n = elf_tables::name_size(data, offset as usize, MAX_NAME as u32)?;
    text(span(data, offset as usize, n)?)
}

fn static_symbols<'a>(
    headers: &[SectionHeader<'a>],
    big: bool,
    wide: bool,
) -> Option<Vec<Sym<'a>>> {
    let mut out = Vec::new();
    let Some(sym) = headers.iter().rfind(|h| h.sh_type == 2) else {
        return Some(out);
    };
    let names = strings(headers, sym.sh_link)?;
    let bytes = sym.data?;
    let stride = if wide { 24 } else { 16 };
    if sym.sh_entsize != stride as u64
        || bytes.len() % stride != 0
        || bytes.len() / stride > MAX_RECORDS
    {
        return None;
    }
    for row in bytes.chunks_exact(stride) {
        let (st_name, st_info, st_other, st_shndx, st_value, st_size) =
            elf_tables::symbol(row, big, wide)?;
        if st_shndx == 0xffff {
            return None;
        }
        let name = name_at(names, st_name)?;
        out.push(Sym {
            name,
            st_name,
            st_info,
            st_other,
            st_shndx,
            st_value,
            st_size,
        });
    }
    Some(out)
}

impl<'a> Elf<'a> {
    /// Read section headers, linked section names and the final SHT_SYMTAB.
    /// No compressed-section expansion or dynamic symbol lookup is performed.
    pub fn tables(&self) -> Option<ElfTables<'a>> {
        let xs = self.file;
        let (_, big, wide) = format_view::identify(xs)?;
        let (off, stride, count, names) = elf_tables::directory(xs, big, wide)?;
        let mut section_headers = Vec::new();
        if off == 0 {
            if count != 0 || names != 0 {
                return None;
            }
            return Some(ElfTables {
                section_headers,
                syms: Vec::new(),
            });
        }
        let size = if wide { 64 } else { 40 };
        if stride as usize != size {
            return None;
        }
        let first = elf_tables::section(span(xs, off as usize, size)?, big, wide)?;
        if first.1 != 0 {
            return None;
        }
        let n = if count == 0 { first.5 } else { count as u64 };
        if n == 0 || n > MAX_RECORDS as u64 {
            return None;
        }
        let table = records(xs, off as usize, n as u32, stride as u32)?;
        for row in table.chunks_exact(size) {
            let (
                sh_name,
                sh_type,
                sh_flags,
                sh_addr,
                sh_offset,
                sh_size,
                sh_link,
                sh_info,
                sh_addralign,
                sh_entsize,
            ) = elf_tables::section(row, big, wide)?;
            let data = if sh_type == 0 || sh_type == 8 {
                None
            } else {
                Some(span(xs, sh_offset as usize, sh_size as usize)?)
            };
            section_headers.push(SectionHeader {
                name: "",
                sh_name,
                sh_type,
                sh_flags,
                sh_addr,
                sh_offset,
                sh_size,
                sh_link,
                sh_info,
                sh_addralign,
                sh_entsize,
                data,
            });
        }
        let names_idx = if names == 0xffff {
            first.6
        } else {
            names as u32
        };
        let pool = if names_idx == 0 {
            &xs[..0]
        } else {
            strings(&section_headers, names_idx)?
        };
        for h in &mut section_headers {
            h.name = name_at(pool, h.sh_name)?;
        }
        let syms = static_symbols(&section_headers, big, wide)?;
        Some(ElfTables {
            section_headers,
            syms,
        })
    }
}
