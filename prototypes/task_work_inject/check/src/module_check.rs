// SPDX-License-Identifier: GPL-2.0-only

//! Verification of an aarch64 GKI loadable kernel module.

use std::collections::{BTreeMap, BTreeSet};
use std::fs;
use std::path::Path;

pub const DEFAULT_FORBIDDEN_SYMBOLS: &[&str] = &["kallsyms_lookup_name"];

const ET_REL: u16 = 1;
const EM_AARCH64: u16 = 183;
const SHT_SYMTAB: u32 = 2;
const SHN_UNDEF: u16 = 0;

#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SymversEntry {
    pub crc: u32,
    pub module: String,
    pub export: String,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyOptions {
    pub expected_vermagic: String,
    pub symvers: String,
    pub whitelist: BTreeSet<String>,
    pub forbidden: BTreeSet<String>,
}

#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub struct VerifyReport {
    pub architecture: String,
    pub vermagic: String,
    pub license: String,
    pub module_layout_crc: Option<u32>,
    pub imports: Vec<String>,
    pub versions_entries: usize,
    pub signed: bool,
    pub errors: Vec<String>,
}

impl VerifyReport {
    pub fn ok(&self) -> bool {
        self.errors.is_empty()
    }
}

pub fn parse_symvers(text: &str) -> BTreeMap<String, SymversEntry> {
    let mut entries = BTreeMap::new();
    for line in text.lines() {
        let mut parts = line.split_whitespace();
        let Some(crc_text) = parts.next() else {
            continue;
        };
        let Some(symbol) = parts.next() else {
            continue;
        };
        let Some(module) = parts.next() else {
            continue;
        };
        let Some(export) = parts.next() else {
            continue;
        };
        let crc_text = crc_text
            .strip_prefix("0x")
            .or_else(|| crc_text.strip_prefix("0X"))
            .unwrap_or(crc_text);
        let Ok(crc) = u32::from_str_radix(crc_text, 16) else {
            continue;
        };
        entries.insert(
            symbol.to_string(),
            SymversEntry {
                crc,
                module: module.to_string(),
                export: export.to_string(),
            },
        );
    }
    entries
}

pub fn add_whitelist_text(text: &str, symbols: &mut BTreeSet<String>) {
    for line in text.lines() {
        let line = line.split('#').next().unwrap_or("").trim();
        if line.is_empty() || line.starts_with('[') {
            continue;
        }
        if let Some(symbol) = line.split_whitespace().next() {
            symbols.insert(symbol.to_string());
        }
    }
}

pub fn read_whitelist(path: &Path) -> Result<BTreeSet<String>, String> {
    let metadata =
        fs::metadata(path).map_err(|error| format!("cannot stat {}: {error}", path.display()))?;
    let mut symbols = BTreeSet::new();
    if metadata.is_dir() {
        let mut paths: Vec<_> = fs::read_dir(path)
            .map_err(|error| format!("cannot read directory {}: {error}", path.display()))?
            .filter_map(Result::ok)
            .map(|entry| entry.path())
            .filter(|entry| entry.is_file())
            .collect();
        paths.sort();
        for entry in paths {
            let text = fs::read_to_string(&entry)
                .map_err(|error| format!("cannot read {}: {error}", entry.display()))?;
            add_whitelist_text(&text, &mut symbols);
        }
    } else if metadata.is_file() {
        let text = fs::read_to_string(path)
            .map_err(|error| format!("cannot read {}: {error}", path.display()))?;
        add_whitelist_text(&text, &mut symbols);
    } else {
        return Err(format!(
            "KMI whitelist path is not a file or directory: {}",
            path.display()
        ));
    }
    if symbols.is_empty() {
        return Err(format!("KMI whitelist is empty: {}", path.display()));
    }
    Ok(symbols)
}

fn read_u16(data: &[u8], offset: usize) -> Result<u16, String> {
    let bytes = data
        .get(offset..offset + 2)
        .ok_or_else(|| format!("ELF truncated at offset {offset}"))?;
    Ok(u16::from_le_bytes([bytes[0], bytes[1]]))
}

fn read_u32(data: &[u8], offset: usize) -> Result<u32, String> {
    let bytes = data
        .get(offset..offset + 4)
        .ok_or_else(|| format!("ELF truncated at offset {offset}"))?;
    Ok(u32::from_le_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]))
}

fn read_u64(data: &[u8], offset: usize) -> Result<u64, String> {
    let bytes = data
        .get(offset..offset + 8)
        .ok_or_else(|| format!("ELF truncated at offset {offset}"))?;
    Ok(u64::from_le_bytes([
        bytes[0], bytes[1], bytes[2], bytes[3], bytes[4], bytes[5], bytes[6], bytes[7],
    ]))
}

fn c_string(data: &[u8], offset: usize) -> Result<&str, String> {
    let tail = data
        .get(offset..)
        .ok_or_else(|| format!("string offset {offset} is out of bounds"))?;
    let end = tail
        .iter()
        .position(|byte| *byte == 0)
        .ok_or_else(|| format!("unterminated string at offset {offset}"))?;
    std::str::from_utf8(&tail[..end])
        .map_err(|error| format!("invalid UTF-8 string at offset {offset}: {error}"))
}

struct Section {
    name: String,
    sh_type: u32,
    offset: usize,
    size: usize,
    link: u32,
    entsize: usize,
}

struct RawSection {
    name_offset: u32,
    sh_type: u32,
    offset: u64,
    size: u64,
    link: u32,
    entsize: u64,
}

pub struct ParsedElf {
    pub vermagic: String,
    pub license: String,
    pub imports: Vec<String>,
    pub versions: BTreeMap<String, u64>,
    pub versions_entries: usize,
    pub missing_versions_section: bool,
    pub signed: bool,
}

fn section_bytes<'a>(data: &'a [u8], section: &Section) -> Result<&'a [u8], String> {
    let end = section
        .offset
        .checked_add(section.size)
        .ok_or_else(|| format!("section {} offset overflow", section.name))?;
    data.get(section.offset..end)
        .ok_or_else(|| format!("section {} is outside the file", section.name))
}

fn parse_sections(data: &[u8]) -> Result<Vec<Section>, String> {
    if data.len() < 64 {
        return Err("ELF header is truncated".to_string());
    }
    if &data[0..4] != b"\x7fELF" {
        return Err("not an ELF file".to_string());
    }
    if data[4] != 2 {
        return Err("ELF is not 64-bit".to_string());
    }
    if data[5] != 1 {
        return Err("ELF is not little-endian".to_string());
    }
    if data[6] != 1 {
        return Err("unsupported ELF identification version".to_string());
    }
    let machine = read_u16(data, 18)?;
    if machine != EM_AARCH64 {
        return Err(format!(
            "ELF machine {machine} is not aarch64 (EM_AARCH64={EM_AARCH64})"
        ));
    }
    let file_type = read_u16(data, 16)?;
    if file_type != ET_REL {
        return Err(format!(
            "ELF type {file_type} is not a relocatable object (ET_REL={ET_REL})"
        ));
    }
    let shoff = usize::try_from(read_u64(data, 40)?)
        .map_err(|_| "ELF section header offset does not fit in memory".to_string())?;
    let shnum = usize::from(read_u16(data, 60)?);
    let shentsize = usize::from(read_u16(data, 58)?);
    let shstrndx = usize::from(read_u16(data, 62)?);
    if shnum == 0 {
        return Err("ELF has no section headers".to_string());
    }
    if shentsize != 64 {
        return Err(format!(
            "unsupported ELF section header size {shentsize}, expected 64"
        ));
    }
    if shstrndx >= shnum {
        return Err("ELF section string table index is out of range".to_string());
    }
    let table_size = shnum
        .checked_mul(shentsize)
        .ok_or_else(|| "ELF section table size overflow".to_string())?;
    let table_end = shoff
        .checked_add(table_size)
        .ok_or_else(|| "ELF section table offset overflow".to_string())?;
    if table_end > data.len() {
        return Err("ELF section header table is truncated".to_string());
    }

    let mut raw = Vec::with_capacity(shnum);
    for index in 0..shnum {
        let header = shoff + index * shentsize;
        raw.push(RawSection {
            name_offset: read_u32(data, header)?,
            sh_type: read_u32(data, header + 4)?,
            offset: read_u64(data, header + 24)?,
            size: read_u64(data, header + 32)?,
            link: read_u32(data, header + 40)?,
            entsize: read_u64(data, header + 56)?,
        });
    }

    let shstr_raw = &raw[shstrndx];
    let shstr_offset = usize::try_from(shstr_raw.offset)
        .map_err(|_| "section string table offset overflow".to_string())?;
    let shstr_size = usize::try_from(shstr_raw.size)
        .map_err(|_| "section string table size overflow".to_string())?;
    let shstr_end = shstr_offset
        .checked_add(shstr_size)
        .ok_or_else(|| "section string table overflow".to_string())?;
    let shstr = data
        .get(shstr_offset..shstr_end)
        .ok_or_else(|| "section string table is outside the file".to_string())?;

    let mut sections = Vec::with_capacity(shnum);
    for entry in raw {
        let name = c_string(shstr, entry.name_offset as usize)?.to_string();
        let offset =
            usize::try_from(entry.offset).map_err(|_| format!("section {name} offset overflow"))?;
        let size =
            usize::try_from(entry.size).map_err(|_| format!("section {name} size overflow"))?;
        let entsize = usize::try_from(entry.entsize)
            .map_err(|_| format!("section {name} entsize overflow"))?;
        sections.push(Section {
            name,
            sh_type: entry.sh_type,
            offset,
            size,
            link: entry.link,
            entsize,
        });
    }
    Ok(sections)
}

pub fn parse_module(data: &[u8]) -> Result<ParsedElf, String> {
    let sections = parse_sections(data)?;
    let find = |name: &str| sections.iter().find(|section| section.name == name);

    let modinfo = find(".modinfo").ok_or_else(|| "missing .modinfo section".to_string())?;
    let modinfo_bytes = section_bytes(data, modinfo)?;
    let mut modinfo_map: BTreeMap<String, Vec<String>> = BTreeMap::new();
    for entry in modinfo_bytes.split(|byte| *byte == 0) {
        if entry.is_empty() {
            continue;
        }
        let entry = std::str::from_utf8(entry)
            .map_err(|error| format!("invalid UTF-8 in .modinfo: {error}"))?;
        if let Some((key, value)) = entry.split_once('=') {
            modinfo_map
                .entry(key.to_string())
                .or_default()
                .push(value.to_string());
        }
    }
    let single = |key: &str| -> Result<String, String> {
        match modinfo_map.get(key) {
            Some(values) if values.len() == 1 => Ok(values[0].clone()),
            Some(_) => Err(format!("duplicate {key} entry in .modinfo")),
            None => Ok(String::new()),
        }
    };
    let vermagic = single("vermagic")?;
    let license = single("license")?;

    let symtab = find(".symtab").ok_or_else(|| "missing .symtab section".to_string())?;
    if symtab.sh_type != SHT_SYMTAB {
        return Err(".symtab is not an ELF symbol table".to_string());
    }
    if symtab.entsize != 24 {
        return Err(format!(
            "unsupported .symtab entry size {}, expected 24",
            symtab.entsize
        ));
    }
    let symtab_bytes = section_bytes(data, symtab)?;
    if symtab_bytes.len() % 24 != 0 {
        return Err(".symtab size is not a multiple of 24".to_string());
    }
    let strtab = sections
        .get(symtab.link as usize)
        .ok_or_else(|| "symbol string table link is out of range".to_string())?;
    if strtab.name != ".strtab" {
        return Err(format!(
            ".symtab links to {} instead of .strtab",
            strtab.name
        ));
    }
    let strtab_bytes = section_bytes(data, strtab)?;
    let mut imports = BTreeSet::new();
    for index in 1..symtab_bytes.len() / 24 {
        let entry = index * 24;
        let name_offset = read_u32(symtab_bytes, entry)? as usize;
        let section_index = read_u16(symtab_bytes, entry + 6)?;
        if section_index == SHN_UNDEF {
            let name = c_string(strtab_bytes, name_offset)?;
            if !name.is_empty() {
                imports.insert(name.to_string());
            }
        }
    }

    let mut versions = BTreeMap::new();
    let mut versions_entries = 0;
    let mut missing_versions_section = false;
    if let Some(versions_section) = find("__versions") {
        let versions_bytes = section_bytes(data, versions_section)?;
        if versions_bytes.len() % 64 != 0 {
            return Err(format!(
                "__versions size {} is not a multiple of 64",
                versions_bytes.len()
            ));
        }
        versions_entries = versions_bytes.len() / 64;
        for index in 0..versions_entries {
            let entry = index * 64;
            let crc = read_u64(versions_bytes, entry)?;
            let name_bytes = &versions_bytes[entry + 8..entry + 64];
            let end = name_bytes
                .iter()
                .position(|byte| *byte == 0)
                .unwrap_or(name_bytes.len());
            let name = std::str::from_utf8(&name_bytes[..end])
                .map_err(|error| format!("invalid UTF-8 in __versions: {error}"))?;
            if name.is_empty() {
                return Err(format!("empty symbol name in __versions entry {index}"));
            }
            if versions.insert(name.to_string(), crc).is_some() {
                return Err(format!("duplicate __versions entry for {name}"));
            }
        }
    } else {
        missing_versions_section = true;
    }

    let marker = b"~Module signature appended~\n";
    Ok(ParsedElf {
        vermagic,
        license,
        imports: imports.into_iter().collect(),
        versions,
        versions_entries,
        missing_versions_section,
        signed: data.ends_with(marker),
    })
}

fn license_is_gpl_compatible(license: &str) -> bool {
    matches!(
        license,
        "GPL"
            | "GPL v2"
            | "GPL and additional rights"
            | "Dual BSD/GPL"
            | "Dual MIT/GPL"
            | "Dual MPL/GPL"
    )
}

pub fn verify_module(data: &[u8], opts: &VerifyOptions) -> Result<VerifyReport, String> {
    let parsed = parse_module(data)?;
    let symvers = parse_symvers(&opts.symvers);
    let mut errors = Vec::new();

    if opts.expected_vermagic.is_empty() {
        errors.push("expected vermagic is empty".to_string());
    } else if parsed.vermagic.is_empty() {
        errors.push("missing vermagic in .modinfo".to_string());
    } else if parsed.vermagic != opts.expected_vermagic {
        errors.push(format!(
            "vermagic mismatch: module has \"{}\", expected \"{}\"",
            parsed.vermagic, opts.expected_vermagic
        ));
    }

    let gpl_compatible = license_is_gpl_compatible(&parsed.license);
    if parsed.license.is_empty() {
        errors.push("missing license in .modinfo".to_string());
    } else if !gpl_compatible {
        errors.push(format!(
            "license \"{}\" is not GPL-compatible",
            parsed.license
        ));
    }

    let mut module_layout_crc = None;
    match parsed.versions.get("module_layout") {
        None => errors.push("missing module_layout in __versions".to_string()),
        Some(&crc) => {
            module_layout_crc = Some(crc as u32);
            match symvers.get("module_layout") {
                None => errors.push("module_layout is missing from Module.symvers".to_string()),
                Some(entry) => {
                    if crc != u64::from(entry.crc) {
                        errors.push(format!(
                            "module_layout CRC mismatch: module=0x{crc:08x}, Module.symvers=0x{:08x}",
                            entry.crc
                        ));
                    }
                }
            }
            if !opts.whitelist.contains("module_layout") {
                errors.push("module_layout is not in KMI whitelist".to_string());
            }
        }
    }

    if parsed.missing_versions_section {
        errors.push("missing __versions section (CONFIG_MODVERSIONS CRC data)".to_string());
    }

    for (name, &crc) in &parsed.versions {
        if name == "module_layout" {
            continue;
        }
        match symvers.get(name) {
            None => errors.push(format!(
                "versioned symbol {name} is missing from Module.symvers"
            )),
            Some(entry) if crc != u64::from(entry.crc) => errors.push(format!(
                "CRC mismatch for {name}: module=0x{crc:08x}, Module.symvers=0x{:08x}",
                entry.crc
            )),
            Some(_) => {}
        }
    }

    for symbol in &parsed.imports {
        match symvers.get(symbol) {
            None => errors.push(format!(
                "undefined symbol {symbol} is missing from Module.symvers"
            )),
            Some(entry) => {
                if entry.export == "EXPORT_SYMBOL_GPL" && !gpl_compatible {
                    errors.push(format!(
                        "GPL-only import {symbol} (EXPORT_SYMBOL_GPL) requires a GPL-compatible license"
                    ));
                }
            }
        }
        if !opts.whitelist.contains(symbol) {
            errors.push(format!("undefined symbol {symbol} is not in KMI whitelist"));
        }
        if !parsed.versions.contains_key(symbol) {
            errors.push(format!("missing __versions CRC for import {symbol}"));
        }
        if opts.forbidden.contains(symbol) {
            errors.push(format!("forbidden symbol imported: {symbol}"));
        }
    }

    Ok(VerifyReport {
        architecture: "aarch64 (ELF64 little-endian relocatable)".to_string(),
        vermagic: parsed.vermagic,
        license: parsed.license,
        module_layout_crc,
        imports: parsed.imports,
        versions_entries: parsed.versions_entries,
        signed: parsed.signed,
        errors,
    })
}

#[cfg(test)]
mod tests {
    use super::*;

    const VERMAGIC: &str = "6.12.97-android16-7-g68cbc68b62af-ab17208047-4k SMP preempt mod_unload modversions aarch64";
    const LAYOUT_CRC: u32 = 0x81dc_4d9e;
    const LAYOUT_CRC_U64: u64 = 0x81dc_4d9e;
    const PRINTK_CRC_U64: u64 = 0x1db2_b516;
    const TASK_WORK_CRC_U64: u64 = 0xa811_3ea1;

    type Import = (String, u64, Option<(u32, &'static str)>);

    struct Fixture {
        vermagic: String,
        license: String,
        machine: u16,
        imports: Vec<Import>,
        versions: Vec<(u64, String)>,
    }

    impl Fixture {
        fn valid() -> Self {
            Self {
                vermagic: VERMAGIC.to_string(),
                license: "GPL".to_string(),
                machine: 183,
                imports: vec![
                    ("_printk".to_string(), PRINTK_CRC_U64, None),
                    (
                        "task_work_add".to_string(),
                        TASK_WORK_CRC_U64,
                        Some((TASK_WORK_CRC_U64 as u32, "EXPORT_SYMBOL_GPL")),
                    ),
                ],
                versions: vec![
                    (LAYOUT_CRC_U64, "module_layout".to_string()),
                    (PRINTK_CRC_U64, "_printk".to_string()),
                    (TASK_WORK_CRC_U64, "task_work_add".to_string()),
                ],
            }
        }

        fn symvers(&self) -> String {
            let mut lines = vec![format!(
                "0x{LAYOUT_CRC:08x}\tmodule_layout\tvmlinux\tEXPORT_SYMBOL\t"
            )];
            for (name, crc, export) in &self.imports {
                let export = export.map(|(_, export)| export).unwrap_or("EXPORT_SYMBOL");
                lines.push(format!("0x{crc:08x}\t{name}\tvmlinux\t{export}\t"));
            }
            lines.join("\n") + "\n"
        }

        fn whitelist(&self) -> BTreeSet<String> {
            let mut symbols = BTreeSet::from(["module_layout".to_string()]);
            for (name, _, _) in &self.imports {
                symbols.insert(name.clone());
            }
            symbols
        }

        fn options(&self) -> VerifyOptions {
            VerifyOptions {
                expected_vermagic: VERMAGIC.to_string(),
                symvers: self.symvers(),
                whitelist: self.whitelist(),
                forbidden: BTreeSet::from(["kallsyms_lookup_name".to_string()]),
            }
        }

        fn bytes(&self) -> Vec<u8> {
            build_elf_fixture(self)
        }
    }

    fn put_u16(out: &mut [u8], offset: usize, value: u16) {
        out[offset..offset + 2].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u32(out: &mut [u8], offset: usize, value: u32) {
        out[offset..offset + 4].copy_from_slice(&value.to_le_bytes());
    }

    fn put_u64(out: &mut [u8], offset: usize, value: u64) {
        out[offset..offset + 8].copy_from_slice(&value.to_le_bytes());
    }

    struct Section {
        name: String,
        sh_type: u32,
        data: Vec<u8>,
        link: u32,
        info: u32,
        entsize: u64,
    }

    fn build_elf_fixture(fixture: &Fixture) -> Vec<u8> {
        let mut modinfo = Vec::new();
        modinfo.extend_from_slice(format!("license={}\0", fixture.license).as_bytes());
        modinfo.extend_from_slice(format!("vermagic={}\0", fixture.vermagic).as_bytes());
        modinfo.extend_from_slice(b"name=tr1inj_proto\0");

        let mut strtab = vec![0u8];
        let mut name_offsets = Vec::new();
        for (name, _, _) in &fixture.imports {
            name_offsets.push(strtab.len() as u32);
            strtab.extend_from_slice(name.as_bytes());
            strtab.push(0);
        }

        let mut symtab = vec![0u8; 24];
        for name_offset in name_offsets {
            let mut entry = [0u8; 24];
            put_u32(&mut entry, 0, name_offset);
            entry[4] = 0x10; // STB_GLOBAL | STT_NOTYPE
            put_u16(&mut entry, 6, 0); // SHN_UNDEF
            symtab.extend_from_slice(&entry);
        }

        let mut versions = Vec::new();
        for (crc, name) in &fixture.versions {
            let mut entry = [0u8; 64];
            put_u64(&mut entry, 0, *crc);
            let bytes = name.as_bytes();
            let len = bytes.len().min(55);
            entry[8..8 + len].copy_from_slice(&bytes[..len]);
            versions.extend_from_slice(&entry);
        }

        let names = [
            "",
            ".shstrtab",
            ".modinfo",
            ".strtab",
            ".symtab",
            "__versions",
        ];
        let mut shstrtab = Vec::new();
        let mut name_index = BTreeMap::new();
        for name in names {
            name_index.insert(name, shstrtab.len() as u32);
            shstrtab.extend_from_slice(name.as_bytes());
            shstrtab.push(0);
        }

        let sections = vec![
            Section {
                name: ".shstrtab".to_string(),
                sh_type: 3,
                data: shstrtab,
                link: 0,
                info: 0,
                entsize: 0,
            },
            Section {
                name: ".modinfo".to_string(),
                sh_type: 1,
                data: modinfo,
                link: 0,
                info: 0,
                entsize: 0,
            },
            Section {
                name: ".strtab".to_string(),
                sh_type: 3,
                data: strtab,
                link: 0,
                info: 0,
                entsize: 0,
            },
            Section {
                name: ".symtab".to_string(),
                sh_type: 2,
                data: symtab,
                link: 3,
                info: 1,
                entsize: 24,
            },
            Section {
                name: "__versions".to_string(),
                sh_type: 1,
                data: versions,
                link: 0,
                info: 0,
                entsize: 0,
            },
        ];

        let mut out = vec![0u8; 64];
        out[0..4].copy_from_slice(b"\x7fELF");
        out[4] = 2;
        out[5] = 1;
        out[6] = 1;
        put_u16(&mut out, 16, 1);
        put_u16(&mut out, 18, fixture.machine);
        put_u32(&mut out, 20, 1);
        put_u16(&mut out, 52, 64);
        put_u16(&mut out, 58, 64);
        put_u16(&mut out, 60, (sections.len() + 1) as u16);
        put_u16(&mut out, 62, 1);

        let mut offsets = Vec::new();
        for section in &sections {
            while !out.len().is_multiple_of(8) {
                out.push(0);
            }
            offsets.push(out.len() as u64);
            out.extend_from_slice(&section.data);
        }
        while !out.len().is_multiple_of(8) {
            out.push(0);
        }
        let shoff = out.len() as u64;
        put_u64(&mut out, 40, shoff);
        out.extend_from_slice(&[0u8; 64]);
        for (index, section) in sections.iter().enumerate() {
            let mut header = [0u8; 64];
            put_u32(&mut header, 0, name_index[section.name.as_str()]);
            put_u32(&mut header, 4, section.sh_type);
            put_u64(&mut header, 24, offsets[index]);
            put_u64(&mut header, 32, section.data.len() as u64);
            put_u32(&mut header, 40, section.link);
            put_u32(&mut header, 44, section.info);
            put_u64(&mut header, 48, 1);
            put_u64(&mut header, 56, section.entsize);
            out.extend_from_slice(&header);
        }
        out
    }

    fn verify(fixture: &Fixture) -> Result<VerifyReport, String> {
        verify_module(&fixture.bytes(), &fixture.options())
    }

    #[test]
    fn valid_fixture_passes_all_checks() {
        let fixture = Fixture::valid();
        let report = verify(&fixture).expect("valid fixture parses");
        assert!(report.ok(), "errors: {:?}", report.errors);
        assert_eq!(report.vermagic, VERMAGIC);
        assert_eq!(report.license, "GPL");
        assert_eq!(report.module_layout_crc, Some(LAYOUT_CRC));
        assert_eq!(report.imports, vec!["_printk", "task_work_add"]);
        assert_eq!(report.versions_entries, 3);
        assert!(!report.signed);
        assert!(report.architecture.contains("aarch64"));
    }

    #[test]
    fn broken_vermagic_is_rejected() {
        let mut fixture = Fixture::valid();
        fixture.vermagic =
            "6.12.97-4k-g68cbc68b62af SMP preempt mod_unload modversions aarch64".to_string();
        let report = verify(&fixture).expect("parses");
        assert!(!report.ok());
        assert!(report.errors.iter().any(|error| error.contains("vermagic")));
    }

    #[test]
    fn missing_module_layout_is_rejected() {
        let mut fixture = Fixture::valid();
        fixture.versions.retain(|(_, name)| name != "module_layout");
        let report = verify(&fixture).expect("parses");
        assert!(!report.ok());
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("module_layout"))
        );
    }

    #[test]
    fn module_layout_crc_mismatch_is_rejected() {
        let mut fixture = Fixture::valid();
        fixture.versions[0].0 = LAYOUT_CRC_U64 + 1;
        let report = verify(&fixture).expect("parses");
        assert!(!report.ok());
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("CRC") || error.contains("crc"))
        );
    }

    #[test]
    fn symbol_outside_whitelist_is_rejected() {
        let fixture = Fixture::valid();
        let mut options = fixture.options();
        options.whitelist.remove("task_work_add");
        let report = verify_module(&fixture.bytes(), &options).expect("parses");
        assert!(!report.ok());
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("task_work_add") && error.contains("whitelist"))
        );
    }

    #[test]
    fn symbol_absent_from_symvers_is_rejected() {
        let mut fixture = Fixture::valid();
        fixture
            .imports
            .push(("missing_symbol".to_string(), 0x1234_5678, None));
        fixture
            .versions
            .push((0x1234_5678, "missing_symbol".to_string()));
        let mut options = fixture.options();
        options.symvers = options
            .symvers
            .lines()
            .filter(|line| !line.contains("missing_symbol"))
            .collect::<Vec<_>>()
            .join("\n")
            + "\n";
        options.whitelist.insert("missing_symbol".to_string());
        let report = verify_module(&fixture.bytes(), &options).expect("parses");
        assert!(!report.ok());
        assert!(
            report.errors.iter().any(|error| {
                error.contains("missing_symbol") && error.contains("Module.symvers")
            })
        );
    }

    #[test]
    fn forbidden_symbol_is_rejected() {
        let mut fixture = Fixture::valid();
        fixture.imports.push((
            "kallsyms_lookup_name".to_string(),
            0xabcd_1234,
            Some((0xabcd_1234, "EXPORT_SYMBOL")),
        ));
        fixture
            .versions
            .push((0xabcd_1234, "kallsyms_lookup_name".to_string()));
        let report = verify(&fixture).expect("parses");
        assert!(!report.ok());
        assert!(report.errors.iter().any(|error| {
            error.contains("forbidden") && error.contains("kallsyms_lookup_name")
        }));
    }

    #[test]
    fn non_gpl_license_and_gpl_only_import_are_rejected() {
        let mut fixture = Fixture::valid();
        fixture.license = "Proprietary".to_string();
        let report = verify(&fixture).expect("parses");
        assert!(!report.ok());
        assert!(report.errors.iter().any(|error| error.contains("GPL")));
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("EXPORT_SYMBOL_GPL"))
        );
    }

    #[test]
    fn wrong_architecture_is_rejected() {
        let mut fixture = Fixture::valid();
        fixture.machine = 62;
        let error = verify(&fixture).expect_err("x86_64 must fail");
        assert!(error.contains("aarch64"), "{error}");
    }

    #[test]
    fn missing_symbol_version_is_rejected() {
        let mut fixture = Fixture::valid();
        fixture.versions.retain(|(_, name)| name != "_printk");
        let report = verify(&fixture).expect("parses");
        assert!(!report.ok());
        assert!(
            report
                .errors
                .iter()
                .any(|error| error.contains("_printk") && error.contains("version"))
        );
    }

    #[test]
    fn parses_symvers_and_whitelist_formats() {
        let symvers = parse_symvers("0x81dc4d9e\tmodule_layout\tvmlinux\tEXPORT_SYMBOL\t\n");
        assert_eq!(symvers["module_layout"].crc, LAYOUT_CRC);
        assert_eq!(symvers["module_layout"].export, "EXPORT_SYMBOL");
        let mut symbols = BTreeSet::new();
        add_whitelist_text(
            "[abi_symbol_list]\n# comment\n  task_work_add\n  _printk\n",
            &mut symbols,
        );
        assert_eq!(
            symbols,
            BTreeSet::from(["_printk".to_string(), "task_work_add".to_string()])
        );
    }
}
