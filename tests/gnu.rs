#![cfg(feature = "gnu")]

use std::io::Cursor;

use implib::{Flavor, ImportLibrary, MachineType};
use object::read::{archive::ArchiveFile, coff::CoffFile};
use object::{Object, ObjectSection, ObjectSymbol};

fn archive_bytes(lib: ImportLibrary, case: &str) -> Vec<u8> {
    let mut writer = Cursor::new(Vec::new());
    lib.write_to(&mut writer)
        .unwrap_or_else(|err| panic!("{case}: failed to write archive: {err}"));
    writer.into_inner()
}

fn foo_dll_objects<'a>(data: &'a [u8], case: &str) -> Vec<(&'a str, CoffFile<'a>)> {
    let archive =
        ArchiveFile::parse(data).unwrap_or_else(|err| panic!("{case}: invalid archive: {err}"));
    let members: Vec<_> = archive
        .members()
        .map(|member| {
            let member =
                member.unwrap_or_else(|err| panic!("{case}: invalid archive member: {err}"));
            let name = std::str::from_utf8(member.name()).unwrap_or_else(|err| {
                panic!("{case}: invalid member name {:?}: {err}", member.name())
            });
            let bytes = member
                .data(data)
                .unwrap_or_else(|err| panic!("{case}: cannot read {name}: {err}"));
            let object = CoffFile::parse(bytes)
                .unwrap_or_else(|err| panic!("{case}: invalid COFF in {name}: {err}"));
            (name, object)
        })
        .collect();
    let names: Vec<_> = members
        .iter()
        .filter_map(|(name, member)| {
            let section = member.section_by_name(".idata$7")?;
            let data = section
                .data()
                .unwrap_or_else(|err| panic!("{case}: cannot read {name} .idata$7: {err}"));
            Some((name, data))
        })
        .collect();
    assert!(
        names.iter().any(|(_, data)| *data == b"foo.dll\0"),
        "{case}: expected foo.dll in .idata$7, found {names:?}"
    );
    members
}

#[test]
fn constant_symbols() {
    for (flags, has_stub) in [
        ("CONSTANT", true),
        ("DATA CONSTANT", false),
        ("CONSTANT DATA", false),
    ] {
        let def = format!("LIBRARY foo.dll\nEXPORTS value {flags}");
        let lib = ImportLibrary::new(&def, MachineType::AMD64, Flavor::Gnu)
            .unwrap_or_else(|err| panic!("{flags}: {err}"));
        let bytes = archive_bytes(lib, flags);
        let members = foo_dll_objects(&bytes, flags);
        let defines = |obj: &CoffFile, name: &str| {
            obj.symbols()
                .any(|s| s.is_global() && s.is_definition() && s.name() == Ok(name))
        };
        let (_, obj) = members
            .iter()
            .find(|(_, obj)| defines(obj, "__imp_value"))
            .unwrap_or_else(|| panic!("{flags}: missing __imp_value"));
        assert_eq!(
            defines(obj, "value"),
            has_stub,
            "{flags}: public symbol value"
        );
        let text = obj
            .section_by_name(".text")
            .unwrap_or_else(|| panic!("{flags}: missing .text"));
        assert_eq!(text.size() != 0, has_stub, "{flags}: jump stub");
        assert_eq!(
            text.relocations().count(),
            usize::from(has_stub),
            "{flags}: jump relocation"
        );
    }
}

#[test]
fn import_table_entries() {
    let def = "LIBRARY foo.dll\nEXPORTS\nby_name\nby_ordinal @ 4660 NONAME\n";
    for (machine, ordinal) in [
        (MachineType::I386, &0x8000_1234u32.to_le_bytes()[..]),
        (MachineType::ARMNT, &0x8000_1234u32.to_le_bytes()[..]),
        (
            MachineType::AMD64,
            &0x8000_0000_0000_1234u64.to_le_bytes()[..],
        ),
    ] {
        let case = format!("{machine:?}");
        let lib = ImportLibrary::new(def, machine, Flavor::Gnu)
            .unwrap_or_else(|err| panic!("{case}: {err}"));
        let bytes = archive_bytes(lib, &case);
        let members = foo_dll_objects(&bytes, &case);
        for table in [".idata$4", ".idata$5"] {
            let mut entries = Vec::new();
            for (name, member) in &members {
                let section = member
                    .section_by_name(table)
                    .unwrap_or_else(|| panic!("{machine:?}: {name} is missing {table}"));
                let data = section
                    .data()
                    .unwrap_or_else(|err| panic!("{machine:?}: {name} {table}: {err}"));
                if !data.is_empty() {
                    entries.push((data, section.relocations().count()));
                }
            }
            // One named import, one ordinal and a null terminator.
            entries.sort_unstable();
            let zero = &[0; 8][..ordinal.len()];
            assert_eq!(
                entries,
                [(zero, 0), (zero, 1), (ordinal, 0)],
                "{machine:?} {table}: expected (bytes, relocation count) for terminator, name and ordinal"
            );
        }
    }
}

#[test]
fn alias_to_ordinal_uses_the_linker_symbol() {
    for (machine, symbol, target, ordinal) in [
        (MachineType::AMD64, "__imp_renamed", "exported_name", true),
        (MachineType::I386, "__imp__renamed", "exported_name", false),
        (MachineType::I386, "__imp__renamed", "_exported_name", true),
    ] {
        for operator in ["==", "EXPORTAS"] {
            // The target may be declared after its alias.
            let def = format!(
                "LIBRARY foo.dll\nEXPORTS\nrenamed {operator} {target}\nexported_name @7 NONAME"
            );
            let lib = ImportLibrary::new(&def, machine, Flavor::Gnu).unwrap();
            let bytes = archive_bytes(lib, &def);
            let members = foo_dll_objects(&bytes, &def);
            let (_, obj) = members
                .iter()
                .find(|(_, obj)| obj.symbol_by_name(symbol).is_some())
                .unwrap();
            let by_ordinal = ordinal && operator == "==";
            for table in [".idata$4", ".idata$5"] {
                let section = obj.section_by_name(table).unwrap();
                let expected = match (by_ordinal, machine) {
                    (true, MachineType::AMD64) => 0x8000_0000_0000_0007u64.to_le_bytes().to_vec(),
                    (true, _) => 0x8000_0007u32.to_le_bytes().to_vec(),
                    (false, MachineType::AMD64) => vec![0; 8],
                    (false, _) => vec![0; 4],
                };
                assert_eq!(
                    section.data().unwrap(),
                    expected,
                    "{machine:?} {table}: {def}"
                );
                assert_eq!(section.relocations().count(), usize::from(!by_ordinal));
            }
            let names = obj.section_by_name(".idata$6").unwrap().data().unwrap();
            if by_ordinal {
                assert!(names.is_empty());
            } else {
                assert_eq!(names, format!("\0\0{target}\0").as_bytes());
            }
        }
    }
}

#[test]
fn i386_export_names() {
    use implib::def::{ModuleDef, ParseOptions};

    for (prefix, export, symbol, lookup) in [
        (true, "foo", "__imp__foo", "foo"),
        (true, "_foo", "__imp___foo", "_foo"),
        (true, "_foo@4", "__imp__foo@4", "_foo@4"),
        // Undecorating the symbol gives the requested name directly, so
        // LLVM doesn't defer this alias to the matching ordinal import.
        (
            true,
            "__foo@4 == _foo\nfoo @7 NONAME",
            "__imp___foo@4",
            "_foo",
        ),
        (false, "foo", "__imp_foo", "foo"),
        (false, "_foo DATA", "__imp__foo", "_foo"),
        (false, "_foo = internal", "__imp__foo", "_foo"),
    ] {
        let case = format!("i386 export {export:?}, add_underscores={prefix}");
        let def = ModuleDef::parse_with_options(
            &format!("LIBRARY foo.dll\nEXPORTS\n{export}\n"),
            MachineType::I386,
            ParseOptions::new().add_underscores(prefix),
        )
        .unwrap_or_else(|err| panic!("{case}: {err}"));
        let bytes = archive_bytes(
            ImportLibrary::from_def(def, MachineType::I386, Flavor::Gnu),
            &case,
        );
        let members = foo_dll_objects(&bytes, &case);
        let (name, member) = members
            .iter()
            .find(|(_, o)| o.symbol_by_name(symbol).is_some())
            .unwrap_or_else(|| panic!("{case}: missing {symbol}"));
        let hint_name = member
            .section_by_name(".idata$6")
            .unwrap_or_else(|| panic!("{case}: {name} defines {symbol} but lacks .idata$6"))
            .data()
            .unwrap_or_else(|err| panic!("{case}: {name} .idata$6: {err}"));
        assert_eq!(
            hint_name,
            format!("\0\0{lookup}\0").as_bytes(),
            "{case}: {name} .idata$6"
        );
    }
}

#[test]
fn independent_import_libraries() {
    use object::ObjectSymbol;
    use std::collections::BTreeSet;

    let lib = ImportLibrary::new(
        "LIBRARY foo.dll\nEXPORTS\nfirst\nsecond\n",
        MachineType::AMD64,
        Flavor::Gnu,
    )
    .unwrap();
    let archives = [1, (1 << 64) | 1].map(|id| {
        let case = format!("import ID {id:#x}");
        let bytes = archive_bytes(lib.clone().with_gnu_import_id(id), &case);
        (case, bytes)
    });
    let mut names = BTreeSet::new();
    let mut symbols = BTreeSet::new();
    for (case, bytes) in &archives {
        let mut defined = BTreeSet::new();
        let mut referenced = BTreeSet::new();
        let members = foo_dll_objects(bytes, case);
        for (name, member) in members {
            assert!(names.insert(name), "{case}: duplicate member {name}");
            for symbol in member.symbols().filter(|s| s.is_global()) {
                let symbol_name = symbol
                    .name()
                    .unwrap_or_else(|err| panic!("{name}: invalid symbol name: {err}"));
                if symbol.is_undefined() {
                    // Each selected import refers to the same descriptor.
                    referenced.insert(symbol_name);
                } else {
                    assert!(
                        defined.insert(symbol_name),
                        "{name}: duplicate definition of {symbol_name}"
                    );
                }
            }
        }
        for public in ["first", "__imp_first", "second", "__imp_second"] {
            assert!(
                defined.remove(public),
                "{case}: missing {public} in {defined:?}"
            );
        }
        assert_eq!(
            defined, referenced,
            "{case}: internal definitions and references differ"
        );
        assert_eq!(
            defined.len(),
            2,
            "{case}: expected descriptor and DLL name, got {defined:?}"
        );
        for symbol in defined {
            assert!(
                symbols.insert(symbol),
                "{case}: shared internal symbol {symbol}"
            );
        }
    }
}

#[test]
fn explicit_imports() {
    use implib::{Import, ImportKind, Lookup};

    // The linker symbol and the DLL export need not be the same, even
    // after accounting for i386's leading underscore.
    let imports = [
        Import {
            symbol: "_foo@4",
            kind: ImportKind::Function,
            lookup: Lookup::Name {
                name: "foo",
                hint: Some(0x1234),
            },
        },
        Import {
            symbol: "_value",
            kind: ImportKind::Data,
            lookup: Lookup::Ordinal(0),
        },
    ];
    let mut out = Cursor::new(Vec::new());
    ImportLibrary::from_imports("foo.dll", MachineType::I386, Flavor::Gnu, imports)
        .write_to(&mut out)
        .expect("write explicit i386 imports");
    let members = foo_dll_objects(out.get_ref(), "explicit i386 imports");
    let object = |symbol: &str| {
        members
            .iter()
            .find(|(_, o)| o.symbol_by_name(symbol).is_some())
            .unwrap_or_else(|| panic!("missing i386 symbol {symbol}"))
    };
    let (name, function) = object("_foo@4");
    assert!(
        function.symbol_by_name("__imp__foo@4").is_some(),
        "{name}: missing import pointer"
    );
    let section = function
        .section_by_name(".idata$6")
        .expect("missing function hint/name");
    assert_eq!(
        section.data().expect("read hint/name"),
        b"\x34\x12foo\0",
        "{name}: hint/name"
    );
    let (name, data) = object("__imp__value");
    assert!(
        data.symbol_by_name("_value").is_none(),
        "{name}: unexpected data thunk"
    );
    let section = data.section_by_name(".idata$5").expect("missing data IAT");
    assert_eq!(
        section.data().expect("read IAT"),
        0x8000_0000u32.to_le_bytes(),
        "{name}: ordinal zero"
    );
}
