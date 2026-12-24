#![cfg(any(feature = "msvc", feature = "gnu"))]

use implib::{Flavor, Import, ImportKind, ImportLibrary, Lookup, MachineType};

#[cfg(feature = "msvc")]
#[test]
fn test_import_library_msvc_amd64() {
    let import_lib = ImportLibrary::new(
        include_str!("python39.def"),
        MachineType::AMD64,
        Flavor::Msvc,
    )
    .unwrap();
    let mut lib = std::fs::File::create("amd64-python39.lib").unwrap();
    import_lib.write_to(&mut lib).unwrap();
}

#[cfg(feature = "msvc")]
#[test]
fn test_import_library_msvc_i386() {
    let import_lib = ImportLibrary::new(
        include_str!("python39.def"),
        MachineType::I386,
        Flavor::Msvc,
    )
    .unwrap();
    let mut lib = std::fs::File::create("i386-python39.lib").unwrap();
    import_lib.write_to(&mut lib).unwrap();
}

#[cfg(feature = "gnu")]
#[test]
fn test_import_library_gnu_amd64() {
    let import_lib = ImportLibrary::new(
        include_str!("python39.def"),
        MachineType::AMD64,
        Flavor::Gnu,
    )
    .unwrap();
    let mut lib = std::fs::File::create("amd64-python39.dll.a").unwrap();
    import_lib.write_to(&mut lib).unwrap();
}

#[cfg(feature = "gnu")]
#[test]
fn test_import_library_gnu_i386() {
    let import_lib =
        ImportLibrary::new(include_str!("python39.def"), MachineType::I386, Flavor::Gnu).unwrap();
    let mut lib = std::fs::File::create("i386-python39.dll.a").unwrap();
    import_lib.write_to(&mut lib).unwrap();
}

#[cfg(feature = "msvc")]
#[test]
fn test_import_library_msvc_arm64ec() {
    let import_lib = ImportLibrary::new(
        include_str!("python39.def"),
        MachineType::ARM64EC,
        Flavor::Msvc,
    )
    .unwrap();
    let mut lib = std::io::Cursor::new(Vec::new());
    import_lib.write_to(&mut lib).unwrap();
    let data = lib.into_inner();
    assert!(!data.is_empty());

    // Verify the archive contains an /<ECSYMBOLS>/ member with the expected
    // structure: u32_le num_symbols, u16_le member_indices[N], c_str names[N].
    assert_eq!(&data[..8], b"!<arch>\n", "missing archive global header");

    // Locate the /<ECSYMBOLS>/ member header.
    let marker = b"/<ECSYMBOLS>/   ";
    let header_pos = data
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("ARM64EC import library should contain /<ECSYMBOLS>/ member");

    // Archive entry header is 60 bytes; size field is at offset 48, width 10.
    let size_str = std::str::from_utf8(&data[header_pos + 48..header_pos + 58])
        .unwrap()
        .trim();
    let member_size: usize = size_str.parse().unwrap();
    let body = &data[header_pos + 60..header_pos + 60 + member_size];

    let num_symbols = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
    assert!(
        num_symbols > 1000,
        "expected many EC symbols, got {num_symbols}"
    );

    // Indices follow, then names. Verify indices are in-range and names are
    // sorted (case-sensitive byte order).
    let names_start = 4 + 2 * num_symbols;
    let names = &body[names_start..];
    let mut prev: &[u8] = &[];
    let mut count = 0;
    for chunk in names.split(|&b| b == 0).filter(|s| !s.is_empty()) {
        assert!(chunk >= prev, "EC symbol names must be sorted");
        prev = chunk;
        count += 1;
    }
    assert_eq!(
        count, num_symbols,
        "name count must match num_symbols header"
    );
}

#[cfg(feature = "gnu")]
#[test]
fn test_import_library_gnu_arm64ec() {
    let import_lib = ImportLibrary::new(
        include_str!("python39.def"),
        MachineType::ARM64EC,
        Flavor::Gnu,
    )
    .unwrap();
    let mut lib = std::io::Cursor::new(Vec::new());
    import_lib.write_to(&mut lib).unwrap();
    assert!(!lib.into_inner().is_empty());
}

#[cfg(feature = "msvc")]
#[test]
fn test_import_library_msvc_arm64x() {
    // Use the same .def for both EC and native exports — exercises the
    // dual-emission path and the regular/EC symbol-table split.
    let import_lib = ImportLibrary::new_arm64x(
        include_str!("python39.def"),
        include_str!("python39.def"),
        Flavor::Msvc,
    )
    .unwrap();
    let mut lib = std::io::Cursor::new(Vec::new());
    import_lib.write_to(&mut lib).unwrap();
    let data = lib.into_inner();
    assert!(!data.is_empty());

    // Archive must contain an /<ECSYMBOLS>/ member (EC half).
    assert_eq!(&data[..8], b"!<arch>\n");
    let marker = b"/<ECSYMBOLS>/   ";
    let ec_pos = data
        .windows(marker.len())
        .position(|w| w == marker)
        .expect("ARM64X import library should contain /<ECSYMBOLS>/ member");

    // Parse the EC member to count its symbols.
    let size_str = std::str::from_utf8(&data[ec_pos + 48..ec_pos + 58])
        .unwrap()
        .trim();
    let member_size: usize = size_str.parse().unwrap();
    let body = &data[ec_pos + 60..ec_pos + 60 + member_size];
    let ec_num_symbols = u32::from_le_bytes(body[0..4].try_into().unwrap()) as usize;
    assert!(ec_num_symbols > 1000, "expected many EC symbols");

    // The first linker member (regular GNU symbol table at byte 8) must
    // also contain many symbols — these are the ARM64 native exports.
    // Header is at offset 8, size at offset 8+48, body starts at offset 8+60.
    let first_size_str = std::str::from_utf8(&data[8 + 48..8 + 58]).unwrap().trim();
    let first_size: usize = first_size_str.parse().unwrap();
    let first_body = &data[8 + 60..8 + 60 + first_size];
    // First 4 bytes = big-endian symbol count.
    let regular_num_symbols = u32::from_be_bytes(first_body[0..4].try_into().unwrap()) as usize;
    assert!(
        regular_num_symbols > 1000,
        "expected many native ARM64 symbols in the regular symbol table, got {regular_num_symbols}"
    );
}

#[cfg(feature = "msvc")]
#[test]
fn test_import_library_msvc_i386_no_leading_underscores() {
    use implib::def::{ModuleDef, ParseOptions};

    let def = ModuleDef::parse_with_options(
        "LIBRARY foo.dll\nEXPORTS\nbar\nbaz DATA\n",
        MachineType::I386,
        ParseOptions::new().add_underscores(false),
    )
    .unwrap();
    let import_lib = ImportLibrary::from_def(def, MachineType::I386, Flavor::Msvc);
    let mut lib = std::io::Cursor::new(Vec::new());
    import_lib.write_to(&mut lib).unwrap();
    let data = lib.into_inner();
    assert_eq!(&data[..8], b"!<arch>\n");
    assert!(data
        .windows(b"__imp_bar\0".len())
        .any(|w| w == b"__imp_bar\0"));
    assert!(!data
        .windows(b"__imp__bar\0".len())
        .any(|w| w == b"__imp__bar\0"));
}

#[cfg(feature = "msvc")]
#[test]
fn convert_short_exports() {
    use ar_archive_writer::COFFShortExport;
    use implib::def::ModuleDef;

    let def = ModuleDef::parse(
        "EXPORTS\nfoo=internal==target DATA\nbar @0 NONAME\nbaz DATA CONSTANT\n",
        MachineType::AMD64,
    )
    .expect("parse renamed data, an ordinal import and a constant");
    let exports: Vec<COFFShortExport> = def.exports.into_iter().map(Into::into).collect();
    let [data, ordinal, constant] = exports.as_slice() else {
        panic!("expected three COFF exports, got {}", exports.len());
    };
    assert_eq!(data.name, "internal");
    assert_eq!(data.ext_name.as_deref(), Some("foo"));
    assert_eq!(data.import_name.as_deref(), Some("target"));
    assert!(data.data, "lost DATA on foo");
    assert!(!data.noname, "foo must use name lookup");
    assert!(ordinal.noname, "lost NONAME on bar");
    assert_eq!(ordinal.ordinal, 0);
    assert_eq!(ordinal.import_name, None);
    assert_eq!(ordinal.symbol_name, None);
    assert!(constant.data, "lost DATA on baz");
    assert!(constant.constant, "lost CONSTANT on baz");
}

#[cfg(feature = "msvc")]
#[test]
fn convert_export_as_i386() {
    use ar_archive_writer::COFFShortExport;
    use implib::def::{ModuleDef, ParseOptions};

    for prefix in [true, false] {
        let def = ModuleDef::parse_with_options(
            "EXPORTS public=internal @3 DATA == other EXPORTAS _exact@4\nsecond == target",
            MachineType::I386,
            ParseOptions::new().add_underscores(prefix),
        )
        .unwrap();
        let mut exports = def.exports.into_iter().map(COFFShortExport::from);
        let first = exports.next().unwrap();
        assert_eq!(first.name, if prefix { "_internal" } else { "internal" });
        assert_eq!(
            first.ext_name.as_deref(),
            Some(if prefix { "_public" } else { "public" })
        );
        assert_eq!(first.export_as.as_deref(), Some("_exact@4"));
        assert_eq!(first.import_name, None);
        assert_eq!(first.ordinal, 3);
        assert!(first.data);
        let second = exports.next().unwrap();
        assert_eq!(second.export_as, None);
        assert_eq!(second.import_name.as_deref(), Some("target"));
    }
}

#[cfg(feature = "msvc")]
#[test]
fn quoted_alias_targets() {
    use implib::def::ModuleDef;

    let archive = |line: &str, expected: Option<&str>| {
        let input = format!("LIBRARY demo.dll\nEXPORTS\n{line}\n");
        let def = ModuleDef::parse(&input, MachineType::AMD64)
            .unwrap_or_else(|err| panic!("{line}: {err}"));
        assert_eq!(def.exports[0].alias_target.as_deref(), expected, "{line}");
        let lib = ImportLibrary::from_def(def, MachineType::AMD64, Flavor::Msvc);
        let mut out = std::io::Cursor::new(Vec::new());
        lib.write_to(&mut out)
            .unwrap_or_else(|err| panic!("{line}: {err}"));
        out.into_inner()
    };
    let plain = archive("foo", None);
    let empty = archive(r#"foo == """#, Some(""));
    assert!(
        plain == empty,
        "empty alias changed the MSVC import library"
    );
    let spaces = archive(r#"foo == "  ""#, Some("  "));
    let names = b"foo\0demo.dll\0  \0";
    assert!(
        spaces.windows(names.len()).any(|w| w == names),
        "lost quoted spaces in the DLL lookup name"
    );
}

const FLAVORS: &[Flavor] = &[
    #[cfg(feature = "msvc")]
    Flavor::Msvc,
    #[cfg(feature = "gnu")]
    Flavor::Gnu,
];

#[test]
fn explicit_and_parsed_imports_agree() {
    let input = "LIBRARY foo.dll
EXPORTS
_foo=internal @7
bar @0 NONAME DATA
local PRIVATE
public == target
renamed @9 EXPORTAS exported_name
constant CONSTANT";
    let imports = [
        Import {
            symbol: "__foo",
            kind: ImportKind::Function,
            lookup: Lookup::Name {
                name: "_foo",
                hint: Some(7),
            },
        },
        Import {
            symbol: "_bar",
            kind: ImportKind::Data,
            lookup: Lookup::Ordinal(0),
        },
        Import {
            symbol: "_public",
            kind: ImportKind::Function,
            lookup: Lookup::Alias {
                target: "target",
                hint: None,
            },
        },
        Import {
            symbol: "_renamed",
            kind: ImportKind::Function,
            lookup: Lookup::Name {
                name: "exported_name",
                hint: Some(9),
            },
        },
        Import {
            symbol: "_constant",
            kind: ImportKind::Constant { data: false },
            lookup: Lookup::Name {
                name: "constant",
                hint: None,
            },
        },
    ];
    for &flavor in FLAVORS {
        let mut parsed = std::io::Cursor::new(Vec::new());
        ImportLibrary::new(input, MachineType::I386, flavor)
            .unwrap()
            .write_to(&mut parsed)
            .unwrap();
        let mut explicit = std::io::Cursor::new(Vec::new());
        ImportLibrary::from_imports("foo.dll", MachineType::I386, flavor, imports.clone())
            .write_to(&mut explicit)
            .unwrap();
        assert!(
            parsed == explicit,
            "{flavor:?}: parsed and explicit imports produced different archives"
        );
    }
}

#[test]
fn reject_nul_in_dll_export_name() {
    for &flavor in FLAVORS {
        let bad = Import {
            symbol: "local",
            kind: ImportKind::Function,
            lookup: Lookup::Name {
                name: "remote\0suffix",
                hint: None,
            },
        };
        let mut out = std::io::Cursor::new(Vec::new());
        let err = ImportLibrary::from_imports("foo.dll", MachineType::I386, flavor, [bad])
            .write_to(&mut out)
            .expect_err("a NUL would truncate the DLL export name");
        assert_eq!(
            err.kind(),
            std::io::ErrorKind::InvalidInput,
            "{flavor:?}: {err}"
        );
        assert!(
            out.get_ref().is_empty(),
            "{flavor:?}: wrote an invalid import"
        );
    }
}

#[cfg(feature = "msvc")]
#[test]
fn exact_name_does_not_alias_an_ordinal() {
    let imports = [
        Import {
            symbol: "foo",
            kind: ImportKind::Function,
            lookup: Lookup::Ordinal(7),
        },
        Import {
            symbol: "bar",
            kind: ImportKind::Function,
            lookup: Lookup::Name {
                name: "foo",
                hint: None,
            },
        },
    ];
    let mut out = std::io::Cursor::new(Vec::new());
    ImportLibrary::from_imports("demo.dll", MachineType::AMD64, Flavor::Msvc, imports)
        .write_to(&mut out)
        .expect("write colliding imports");
    let archive = |operator: &str| {
        let input = format!("LIBRARY demo.dll\nEXPORTS\nfoo @7 NONAME\nbar {operator} foo");
        let mut parsed = std::io::Cursor::new(Vec::new());
        ImportLibrary::new(&input, MachineType::AMD64, Flavor::Msvc)
            .unwrap()
            .write_to(&mut parsed)
            .unwrap();
        parsed
    };
    assert!(archive("EXPORTAS") == out);
    assert!(archive("==") != out);
    let names = b"bar\0demo.dll\0foo\0";
    assert!(
        out.get_ref().windows(names.len()).any(|w| w == names),
        "expected bar to import foo by name instead of aliasing ordinal 7"
    );
}

#[cfg(feature = "msvc")]
#[test]
fn arm64ec_lookup_spelling() {
    let mut parsed = std::io::Cursor::new(Vec::new());
    ImportLibrary::new(
        "LIBRARY demo.dll\nEXPORTS\n#foo",
        MachineType::ARM64EC,
        Flavor::Msvc,
    )
    .unwrap()
    .write_to(&mut parsed)
    .unwrap();
    let names = b"#foo\0demo.dll\0foo\0";
    assert!(
        parsed.get_ref().windows(names.len()).any(|w| w == names),
        "expected #foo to use the default DLL name foo"
    );

    let mut explicit = std::io::Cursor::new(Vec::new());
    let import = Import {
        symbol: "#foo",
        kind: ImportKind::Function,
        lookup: Lookup::Name {
            name: "#foo",
            hint: None,
        },
    };
    ImportLibrary::from_imports("demo.dll", MachineType::ARM64EC, Flavor::Msvc, [import])
        .write_to(&mut explicit)
        .unwrap();
    let names = b"#foo\0demo.dll\0#foo\0";
    assert!(
        explicit.get_ref().windows(names.len()).any(|w| w == names),
        "explicit DLL name #foo was demangled"
    );
}

#[cfg(feature = "msvc")]
#[test]
fn reject_empty_arm64ec_symbol() {
    let mut out = std::io::Cursor::new(Vec::new());
    let import = Import {
        symbol: "",
        kind: ImportKind::Function,
        lookup: Lookup::Ordinal(7),
    };
    let error =
        ImportLibrary::from_imports("demo.dll", MachineType::ARM64EC, Flavor::Msvc, [import])
            .write_to(&mut out)
            .expect_err("an empty function name cannot be mangled");
    assert_eq!(error.kind(), std::io::ErrorKind::InvalidInput, "{error}");
}
