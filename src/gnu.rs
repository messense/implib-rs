use std::collections::HashMap;
use std::io::{Error, Seek, Write};

use object::pe::*;
use object::write::{Mangling, Object, Relocation, SectionId, Symbol, SymbolId, SymbolSection};
use object::{
    BinaryFormat, Endianness, SectionFlags, SectionKind, SymbolFlags, SymbolKind, SymbolScope,
};

use ar_archive_writer::{
    write_archive_to_stream, ArchiveKind, NewArchiveMember, DEFAULT_OBJECT_READER,
};

use crate::{Import, ImportLibrary, Lookup, MachineType};

const JMP_IX86_BYTES: [u8; 8] = [0xff, 0x25, 0x00, 0x00, 0x00, 0x00, 0x90, 0x90];
// On i386, `ff 25 disp32` is `jmp dword ptr [disp32]` — an absolute
// indirect jump (no rip-relative addressing). The disp32 must hold the
// absolute VA of the IAT entry, so we use IMAGE_REL_I386_DIR32 (matches
// binutils dlltool's BFD_RELOC_32 for the i386 jtab).
const I386_RELOCATIONS: [(u64, i64, RelocationType); 1] = [(2, 0, IMAGE_REL_I386_DIR32)];
const AMD64_RELOCATIONS: [(u64, i64, RelocationType); 1] = [(2, -4, IMAGE_REL_AMD64_REL32)];

const JMP_ARM_BYTES: [u8; 12] = [
    0x00, 0xc0, 0x9f, 0xe5, /* ldr  ip, [pc] */
    0x00, 0xf0, 0x9c, 0xe5, /* ldr  pc, [ip] */
    0, 0, 0, 0,
];
const ARM_RELOCATIONS: [(u64, i64, RelocationType); 1] = [(8, -4, IMAGE_REL_ARM_REL32)];

const JMP_ARM64_BYTES: [u8; 12] = [
    0x10, 0x00, 0x00, 0x90, /* adrp x16, <(offset >> 12)> */
    0x10, 0x02, 0x40, 0xF9, /* ldr  x16, [x16, <(offset & 0xFFF)>] */
    0x00, 0x02, 0x1F, 0xD6, /* br   x16 */
];
const ARM64_RELOCATIONS: [(u64, i64, RelocationType); 2] = [
    (0, 0, IMAGE_REL_ARM64_PAGEBASE_REL21),
    (4, 0, IMAGE_REL_ARM64_PAGEOFFSET_12L),
];

fn archive_member(obj: Object<'_>, name: String) -> Result<NewArchiveMember<'static>, Error> {
    let data = obj.write().map_err(|e| Error::other(e.to_string()))?;
    Ok(NewArchiveMember::new(data, &DEFAULT_OBJECT_READER, name))
}

impl MachineType {
    fn to_arch(self) -> object::Architecture {
        use object::Architecture::*;
        match self {
            Self::AMD64 => X86_64,
            Self::ARMNT => Arm,
            Self::ARM64 | Self::ARM64EC | Self::ARM64X => Aarch64,
            Self::I386 => I386,
        }
    }

    fn img_rel_relocation(&self) -> RelocationType {
        match self {
            Self::AMD64 => IMAGE_REL_AMD64_ADDR32NB,
            Self::ARMNT => IMAGE_REL_ARM_ADDR32NB,
            Self::ARM64 | Self::ARM64EC | Self::ARM64X => IMAGE_REL_ARM64_ADDR32NB,
            Self::I386 => IMAGE_REL_I386_DIR32NB,
        }
    }
}

// The import lookup and address tables contain one pointer-sized entry
// per import. Its high bit distinguishes an ordinal from a name RVA.
// https://learn.microsoft.com/en-us/windows/win32/debug/pe-format#import-lookup-table
fn append_thunk(obj: &mut Object<'_>, section: SectionId, ordinal: Option<u16>) {
    if obj.architecture().address_size() == Some(object::AddressSize::U32) {
        let value = ordinal.map_or(0, |n| IMAGE_ORDINAL_FLAG32 | u32::from(n));
        obj.append_section_data(section, &value.to_le_bytes(), 4);
    } else {
        let value = ordinal.map_or(0, |n| IMAGE_ORDINAL_FLAG64 | u64::from(n));
        obj.append_section_data(section, &value.to_le_bytes(), 4);
    }
}

fn resolve_ordinal_aliases<S: AsRef<str>>(imports: &mut [Import<S>], machine: MachineType) {
    if matches!(machine, MachineType::ARM64EC | MachineType::ARM64X)
        || !imports
            .iter()
            .any(|i| matches!(i.lookup, Lookup::Alias { .. }))
    {
        return;
    }

    // LLVM resolves deferred aliases against linker symbols, including the
    // i386 prefix. GNU members encode the target ordinal directly instead.
    let ordinals: HashMap<_, _> = imports
        .iter()
        .filter_map(|i| match i.lookup {
            Lookup::Ordinal(n) => Some((i.symbol.as_ref().to_owned(), n)),
            _ => None,
        })
        .collect();
    for import in imports {
        let Lookup::Alias { target, .. } = &import.lookup else {
            continue;
        };
        let target = target.as_ref();
        let Some(&ordinal) = ordinals.get(target) else {
            continue;
        };
        let symbol = import.symbol.as_ref();
        // LLVM prefers a direct name encoding to a weak alias when possible.
        if machine == MachineType::I386 {
            let unprefixed = symbol.strip_prefix(['?', '@', '_']).unwrap_or(symbol);
            if target == unprefixed
                || unprefixed
                    .split_once('@')
                    .is_some_and(|(name, _)| name == target)
            {
                continue;
            }
        }
        if symbol != target {
            import.lookup = Lookup::Ordinal(ordinal);
        }
    }
}

pub(super) fn write_import_library<S: AsRef<str>, W: Write + Seek>(
    mut library: ImportLibrary<S>,
    writer: &mut W,
) -> Result<(), Error> {
    if !library.native_imports.is_empty() {
        return Err(Error::new(
            std::io::ErrorKind::Unsupported,
            "hybrid ARM64X import libraries require MSVC format",
        ));
    }
    resolve_ordinal_aliases(&mut library.imports, library.machine);
    let factory = ObjectFactory::new(
        library.name.as_ref(),
        library.machine,
        library.gnu_import_id,
    );
    // Number imports in declaration order before reversing the archive, so
    // the tail comes first, followed by the head and then the imports.
    let members = library
        .imports
        .into_iter()
        .enumerate()
        .map(|(seq, import)| factory.make_one(seq, import))
        .chain([factory.make_head(), factory.make_tail()])
        .rev()
        .collect::<Result<Vec<_>, _>>()?;
    write_archive_to_stream(writer, &members, ArchiveKind::Gnu, false, None)
}

#[derive(Debug)]
struct ObjectFactory<'a> {
    machine: MachineType,
    import_name: &'a str,
    stem: String,
}

impl<'a> ObjectFactory<'a> {
    fn new(import_name: &'a str, machine: MachineType, import_id: Option<u128>) -> Self {
        Self {
            machine,
            import_name,
            stem: match import_id {
                Some(id) => format!("implib_{id:032x}"),
                None => import_name.replace('.', "_"),
            },
        }
    }
    fn make_relocation(
        &self,
        offset: u64,
        symbol: SymbolId,
        addend: i64,
        rel_kind: RelocationType,
    ) -> Relocation {
        Relocation {
            offset,
            symbol,
            addend,
            flags: object::RelocationFlags::Coff { typ: rel_kind },
        }
    }
    fn make_head(&self) -> Result<NewArchiveMember<'static>, Error> {
        let mut obj = Object::new(
            BinaryFormat::Coff,
            self.machine.to_arch(),
            Endianness::Little,
        );
        let text_sec = obj.add_section(Vec::new(), b".text".to_vec(), SectionKind::Text);
        obj.section_mut(text_sec).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_16BYTES
                | IMAGE_SCN_CNT_CODE
                | IMAGE_SCN_MEM_EXECUTE
                | IMAGE_SCN_MEM_READ,
        };

        let data_sec = obj.add_section(Vec::new(), b".data".to_vec(), SectionKind::Data);
        obj.section_mut(data_sec).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_16BYTES
                | IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
        };

        let bss_sec = obj.add_section(Vec::new(), b".bss".to_vec(), SectionKind::UninitializedData);
        obj.section_mut(bss_sec).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_16BYTES
                | IMAGE_SCN_CNT_UNINITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
        };

        let id2 = obj.add_section(Vec::new(), b".idata$2".to_vec(), SectionKind::Data);
        let id5 = obj.add_section(Vec::new(), b".idata$5".to_vec(), SectionKind::Data);
        obj.section_mut(id5).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_4BYTES
                | IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
        };
        let id4 = obj.add_section(Vec::new(), b".idata$4".to_vec(), SectionKind::Data);
        obj.section_mut(id4).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_4BYTES
                | IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
        };

        obj.add_file_symbol(b"fake".to_vec());
        let id5_sym = obj.section_symbol(id5);
        let id4_sym = obj.section_symbol(id4);
        let img_rel = self.machine.img_rel_relocation();
        obj.add_relocation(id2, self.make_relocation(0, id4_sym, 0, img_rel))
            .map_err(|e| Error::other(e.to_string()))?;
        obj.add_relocation(id2, self.make_relocation(16, id5_sym, 0, img_rel))
            .map_err(|e| Error::other(e.to_string()))?;

        let head_sym = Symbol {
            name: format!("_head_{}", self.stem).into_bytes(),
            value: 0,
            size: 0,
            kind: SymbolKind::Data,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Section(id2),
            flags: SymbolFlags::None,
        };
        obj.add_symbol(head_sym);

        let iname_sym = Symbol {
            name: format!("{}_iname", self.stem).into_bytes(),
            value: 0,
            size: 0,
            kind: SymbolKind::Data,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        };
        let iname_sym_id = obj.add_symbol(iname_sym);

        obj.append_section_data(id2, &[0; 20], 4);
        obj.add_relocation(id2, self.make_relocation(12, iname_sym_id, 0, img_rel))
            .map_err(|e| Error::other(e.to_string()))?;
        archive_member(obj, format!("{}_a_h.o", self.stem))
    }

    fn make_tail(&self) -> Result<NewArchiveMember<'static>, Error> {
        let mut obj = Object::new(
            BinaryFormat::Coff,
            self.machine.to_arch(),
            Endianness::Little,
        );
        let text_sec = obj.add_section(Vec::new(), b".text".to_vec(), SectionKind::Text);
        obj.section_mut(text_sec).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_16BYTES
                | IMAGE_SCN_CNT_CODE
                | IMAGE_SCN_MEM_EXECUTE
                | IMAGE_SCN_MEM_READ,
        };

        let data_sec = obj.add_section(Vec::new(), b".data".to_vec(), SectionKind::Data);
        obj.section_mut(data_sec).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_16BYTES
                | IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
        };

        let bss_sec = obj.add_section(Vec::new(), b".bss".to_vec(), SectionKind::UninitializedData);
        obj.section_mut(bss_sec).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_16BYTES
                | IMAGE_SCN_CNT_UNINITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
        };

        let id4 = obj.add_section(Vec::new(), b".idata$4".to_vec(), SectionKind::Data);
        obj.section_mut(id4).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_4BYTES
                | IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
        };
        let id5 = obj.add_section(Vec::new(), b".idata$5".to_vec(), SectionKind::Data);
        obj.section_mut(id5).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_4BYTES
                | IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
        };
        let id7 = obj.add_section(Vec::new(), b".idata$7".to_vec(), SectionKind::Data);
        obj.section_mut(id7).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_4BYTES
                | IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
        };

        obj.add_file_symbol(b"fake".to_vec());

        let iname_sym = Symbol {
            name: format!("{}_iname", self.stem).into_bytes(),
            value: 0,
            size: 0,
            kind: SymbolKind::Data,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Section(id7),
            flags: SymbolFlags::None,
        };
        obj.add_symbol(iname_sym);

        append_thunk(&mut obj, id4, None);
        append_thunk(&mut obj, id5, None);

        let mut import_name_bytes = self.import_name.as_bytes().to_vec();
        import_name_bytes.push(b'\0');
        obj.set_section_data(id7, import_name_bytes, 4);

        archive_member(obj, format!("{}_a_t.o", self.stem))
    }

    fn make_one<S: AsRef<str>>(
        &self,
        seq: usize,
        import: Import<S>,
    ) -> Result<NewArchiveMember<'static>, Error> {
        let symbol = import.symbol.as_ref();
        let mut obj = Object::new(
            BinaryFormat::Coff,
            self.machine.to_arch(),
            Endianness::Little,
        );

        let text_sec = obj.add_section(Vec::new(), b".text".to_vec(), SectionKind::Text);
        obj.section_mut(text_sec).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_4BYTES
                | IMAGE_SCN_CNT_CODE
                | IMAGE_SCN_MEM_EXECUTE
                | IMAGE_SCN_MEM_READ,
        };

        let data_sec = obj.add_section(Vec::new(), b".data".to_vec(), SectionKind::Data);
        obj.section_mut(data_sec).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_4BYTES
                | IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
        };

        let bss_sec = obj.add_section(Vec::new(), b".bss".to_vec(), SectionKind::UninitializedData);
        obj.section_mut(bss_sec).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_4BYTES
                | IMAGE_SCN_CNT_UNINITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
        };

        let id7 = obj.add_section(Vec::new(), b".idata$7".to_vec(), SectionKind::Data);
        obj.section_mut(id7).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_4BYTES
                | IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
        };
        let id5 = obj.add_section(Vec::new(), b".idata$5".to_vec(), SectionKind::Data);
        obj.section_mut(id5).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_4BYTES
                | IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
        };
        let id4 = obj.add_section(Vec::new(), b".idata$4".to_vec(), SectionKind::Data);
        obj.section_mut(id4).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_4BYTES
                | IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
        };
        let id6 = obj.add_section(Vec::new(), b".idata$6".to_vec(), SectionKind::Data);
        obj.section_mut(id6).flags = SectionFlags::Coff {
            characteristics: IMAGE_SCN_ALIGN_2BYTES
                | IMAGE_SCN_CNT_INITIALIZED_DATA
                | IMAGE_SCN_MEM_READ
                | IMAGE_SCN_MEM_WRITE,
        };

        let head_sym = Symbol {
            name: format!("_head_{}", self.stem).into_bytes(),
            value: 0,
            size: 0,
            kind: SymbolKind::Data,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Undefined,
            flags: SymbolFlags::None,
        };
        let head_sym = obj.add_symbol(head_sym);

        // All subsequent symbols should be added unmangled.
        obj.mangling = Mangling::None;

        if !import.kind.is_data() {
            let exp_sym = Symbol {
                name: symbol.as_bytes().to_vec(),
                value: 0,
                size: 0,
                kind: SymbolKind::Data,
                scope: SymbolScope::Dynamic,
                weak: false,
                section: SymbolSection::Section(text_sec),
                flags: SymbolFlags::None,
            };
            obj.add_symbol(exp_sym);
        }
        let exp_imp_sym = Symbol {
            name: format!("__imp_{symbol}").into_bytes(),
            value: 0,
            size: 0,
            kind: SymbolKind::Data,
            scope: SymbolScope::Dynamic,
            weak: false,
            section: SymbolSection::Section(id5),
            flags: SymbolFlags::None,
        };
        let exp_imp_sym = obj.add_symbol(exp_imp_sym);

        if !import.kind.is_data() {
            let (jmp_stub, relocations) = match self.machine {
                MachineType::I386 => (&JMP_IX86_BYTES[..], &I386_RELOCATIONS[..]),
                MachineType::ARMNT => (&JMP_ARM_BYTES[..], &ARM_RELOCATIONS[..]),
                MachineType::AMD64 => (&JMP_IX86_BYTES[..], &AMD64_RELOCATIONS[..]),
                MachineType::ARM64 | MachineType::ARM64EC | MachineType::ARM64X => {
                    (&JMP_ARM64_BYTES[..], &ARM64_RELOCATIONS[..])
                }
            };
            obj.append_section_data(text_sec, jmp_stub, 4);
            for &(offset, addend, kind) in relocations {
                obj.add_relocation(
                    text_sec,
                    self.make_relocation(offset, exp_imp_sym, addend, kind),
                )
                .map_err(|e| Error::other(e.to_string()))?;
            }
        }

        let img_rel = self.machine.img_rel_relocation();

        obj.append_section_data(id7, &[0; 4], 4);
        obj.add_relocation(id7, self.make_relocation(0, head_sym, 0, img_rel))
            .map_err(|e| Error::other(e.to_string()))?;

        let named = match &import.lookup {
            Lookup::Ordinal(n) => {
                for section in [id4, id5] {
                    append_thunk(&mut obj, section, Some(*n));
                }
                None
            }
            Lookup::BySymbol { hint } => Some((symbol, hint)),
            Lookup::Name { name, hint } => Some((name.as_ref(), hint)),
            Lookup::Alias { target, hint } => Some((target.as_ref(), hint)),
        };
        if let Some((name, hint)) = named {
            let id6_sym = obj.section_symbol(id6);
            for section in [id4, id5] {
                append_thunk(&mut obj, section, None);
                obj.add_relocation(section, self.make_relocation(0, id6_sym, 0, img_rel))
                    .map_err(|e| Error::other(e.to_string()))?;
            }
            let mut data = Vec::with_capacity(2 + name.len() + 1);
            data.extend_from_slice(&hint.unwrap_or(0).to_le_bytes());
            data.extend_from_slice(name.as_bytes());
            data.push(0);
            obj.set_section_data(id6, data, 2);
        }

        let name = format!("{}_a_s{:05}.o", self.stem, seq);

        archive_member(obj, name)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::ImportKind;
    use std::io::Cursor;

    #[test]
    fn test_machine_type_values_match_pe_constants() {
        assert_eq!(MachineType::I386 as u16, IMAGE_FILE_MACHINE_I386.0);
        assert_eq!(MachineType::ARMNT as u16, IMAGE_FILE_MACHINE_ARMNT.0);
        assert_eq!(MachineType::AMD64 as u16, IMAGE_FILE_MACHINE_AMD64.0);
        assert_eq!(MachineType::ARM64 as u16, IMAGE_FILE_MACHINE_ARM64.0);
        assert_eq!(MachineType::ARM64EC as u16, IMAGE_FILE_MACHINE_ARM64EC.0);
        assert_eq!(MachineType::ARM64X as u16, IMAGE_FILE_MACHINE_ARM64X.0);
    }

    #[test]
    fn test_gnu_with_bad_input() {
        let lib =
            crate::ImportLibrary::new("EXPORTS D\u{c}\0", MachineType::AMD64, crate::Flavor::Gnu)
                .unwrap();
        let err = lib.write_to(&mut Cursor::new(Vec::new())).unwrap_err();
        assert_eq!(err.kind(), std::io::ErrorKind::InvalidInput, "{err}");
    }

    /// Regression test for the i386 jump-stub relocation. The `ff 25 disp32`
    /// instruction is an absolute indirect jump on i386, so the disp32 must
    /// be patched with the absolute VA of the IAT entry. This requires
    /// `IMAGE_REL_I386_DIR32` (not `_REL32`), an addend of 0 (encoded as a
    /// zero in the section data, since COFF has no explicit addend field),
    /// and the relocation must point at the `__imp__<name>` symbol.
    #[test]
    fn test_i386_jump_stub_relocation() {
        let factory = ObjectFactory::new("foo.dll", MachineType::I386, None);
        let import = Import {
            symbol: "_bar",
            kind: ImportKind::Function,
            lookup: Lookup::Name {
                name: "bar",
                hint: None,
            },
        };
        let member = factory.make_one(0, import).unwrap();
        let coff = member.buf.as_ref().as_ref();

        // --- Parse COFF file header (20 bytes) ---
        let machine = u16::from_le_bytes(coff[0..2].try_into().unwrap());
        let nsections = u16::from_le_bytes(coff[2..4].try_into().unwrap()) as usize;
        let sym_table_ptr = u32::from_le_bytes(coff[8..12].try_into().unwrap()) as usize;
        let nsymbols = u32::from_le_bytes(coff[12..16].try_into().unwrap()) as usize;
        assert_eq!(machine, IMAGE_FILE_MACHINE_I386.0);

        // --- Walk section table to find .text ---
        let sec_start = 20;
        let mut text_raw_ptr = 0usize;
        let mut text_raw_size = 0usize;
        let mut text_reloc_ptr = 0usize;
        let mut text_nreloc = 0usize;
        for i in 0..nsections {
            let off = sec_start + i * 40;
            let name = &coff[off..off + 8];
            let trimmed_end = name.iter().position(|&b| b == 0).unwrap_or(8);
            if &name[..trimmed_end] == b".text" {
                text_raw_size =
                    u32::from_le_bytes(coff[off + 16..off + 20].try_into().unwrap()) as usize;
                text_raw_ptr =
                    u32::from_le_bytes(coff[off + 20..off + 24].try_into().unwrap()) as usize;
                text_reloc_ptr =
                    u32::from_le_bytes(coff[off + 24..off + 28].try_into().unwrap()) as usize;
                text_nreloc =
                    u16::from_le_bytes(coff[off + 32..off + 34].try_into().unwrap()) as usize;
                break;
            }
        }
        assert_ne!(text_raw_ptr, 0, ".text section not found");

        // --- Verify .text contents are the i386 jump stub ---
        let text = &coff[text_raw_ptr..text_raw_ptr + text_raw_size];
        assert_eq!(
            text,
            &JMP_IX86_BYTES[..],
            ".text should contain `ff 25 00 00 00 00 90 90`"
        );
        // The disp32 field at offset 2 is the implicit addend; must be 0.
        let implicit_addend = u32::from_le_bytes(text[2..6].try_into().unwrap());
        assert_eq!(implicit_addend, 0, "disp32 (implicit addend) must be 0");

        // --- Verify the .text relocation: offset 2, IMAGE_REL_I386_DIR32 ---
        assert_eq!(text_nreloc, 1, ".text should have exactly one relocation");
        let rel = &coff[text_reloc_ptr..text_reloc_ptr + 10];
        let rel_va = u32::from_le_bytes(rel[0..4].try_into().unwrap());
        let sym_idx = u32::from_le_bytes(rel[4..8].try_into().unwrap()) as usize;
        let rel_type = u16::from_le_bytes(rel[8..10].try_into().unwrap());
        assert_eq!(rel_va, 2, "relocation must patch disp32 at offset 2");
        assert_eq!(
            rel_type, IMAGE_REL_I386_DIR32.0,
            "i386 thunk must use absolute DIR32 (got 0x{:x}); REL32 here would silently \
             produce thunks that fault on the first call",
            rel_type
        );

        // --- Verify the relocation targets `__imp__bar` ---
        // Each COFF symbol record is 18 bytes. Name: either inline 8 bytes
        // or {0,0,0,0, offset_into_string_table_u32}.
        let sym_off = sym_table_ptr + sym_idx * 18;
        let name_field = &coff[sym_off..sym_off + 8];
        let target_name: Vec<u8> = if name_field[0..4] == [0, 0, 0, 0] {
            let str_off = u32::from_le_bytes(name_field[4..8].try_into().unwrap()) as usize;
            let str_table_off = sym_table_ptr + nsymbols * 18;
            let s = &coff[str_table_off + str_off..];
            s[..s.iter().position(|&b| b == 0).unwrap()].to_vec()
        } else {
            let end = name_field.iter().position(|&b| b == 0).unwrap_or(8);
            name_field[..end].to_vec()
        };
        assert_eq!(
            target_name,
            b"__imp__bar",
            "i386 thunk reloc target must be `__imp__<mangled-name>`; got {:?}",
            std::str::from_utf8(&target_name)
        );
    }

    #[ignore]
    #[test]
    fn debug_head_tail_export() {
        let factory = ObjectFactory::new("python39.dll", MachineType::AMD64, None);
        let head = factory.make_head().unwrap();
        std::fs::write("head.o", head.buf.as_ref()).unwrap();

        let tail = factory.make_tail().unwrap();
        std::fs::write("tail.o", tail.buf.as_ref()).unwrap();

        let import = Import {
            symbol: "PyAST_CompileEx",
            kind: ImportKind::Function,
            lookup: Lookup::Name {
                name: "PyAST_CompileEx",
                hint: None,
            },
        };
        let exp = factory.make_one(0, import).unwrap();
        std::fs::write("exp.o", exp.buf.as_ref()).unwrap();
    }
}
