use std::io::{Error, Seek, Write};

use ar_archive_writer::{COFFShortExport, MachineTypes};

use crate::def::ShortExport;
use crate::{Import, ImportKind, ImportLibrary, Lookup, MachineType};

impl MachineType {
    fn to_ar_machine(self) -> MachineTypes {
        match self {
            Self::I386 => MachineTypes::I386,
            Self::ARMNT => MachineTypes::ARMNT,
            Self::AMD64 => MachineTypes::AMD64,
            Self::ARM64 => MachineTypes::ARM64,
            Self::ARM64EC => MachineTypes::ARM64EC,
            Self::ARM64X => MachineTypes::ARM64X,
        }
    }
}

fn coff_export<S: Into<String>>(import: Import<S>) -> COFFShortExport {
    // IMPORT_NAME_EXPORTAS encodes an exact lookup. Passing that name as
    // import_name instead can create a weak alias to an unrelated ordinal
    // import whose linker symbol happens to match the requested DLL name.
    let (ordinal, noname, import_name, export_as) = match import.lookup {
        Lookup::BySymbol { hint } => (hint.unwrap_or(0), false, None, None),
        Lookup::Ordinal(n) => (n, true, None, None),
        Lookup::Name { name, hint } => (hint.unwrap_or(0), false, None, Some(name.into())),
        Lookup::Alias { target, hint } => (hint.unwrap_or(0), false, Some(target.into()), None),
    };
    COFFShortExport {
        name: import.symbol.into(),
        ext_name: None,
        symbol_name: None,
        import_name,
        export_as,
        ordinal,
        noname,
        data: import.kind.is_data(),
        private: false,
        constant: matches!(import.kind, ImportKind::Constant { .. }),
    }
}

impl From<ShortExport> for COFFShortExport {
    fn from(export: ShortExport) -> Self {
        let mut coff = coff_export(export.import);
        if let Some(internal) = export.internal_name {
            coff.ext_name = Some(coff.name);
            coff.name = internal;
        }
        coff.import_name = export.alias_target.filter(|name| !name.is_empty());
        // An alias overrides the implicit DLL spelling of a decorated i386 symbol.
        if coff.import_name.is_some() {
            coff.export_as = None;
        }
        coff.private = export.private;
        coff
    }
}

fn encode<S: Into<String>>(import: Import<S>, machine: MachineType) -> COFFShortExport {
    let mut coff = coff_export(import);
    // Use the compact encoding when it already gives the requested name.
    // ARM64EC applies its own mangling, so keep the exact name there.
    let default = match machine {
        MachineType::I386 if !coff.name.contains('@') => {
            coff.name.strip_prefix('_').unwrap_or(&coff.name)
        }
        MachineType::ARM64EC | MachineType::ARM64X => return coff,
        _ => &coff.name,
    };
    if coff.export_as.as_deref() == Some(default) {
        coff.export_as = None;
    }
    coff
}

pub(super) fn write_import_library<S: AsRef<str> + Into<String>, W: Write + Seek>(
    library: ImportLibrary<S>,
    writer: &mut W,
) -> Result<(), Error> {
    let exports: Vec<_> = library
        .imports
        .into_iter()
        .map(|i| encode(i, library.machine))
        .collect();
    let native_exports: Vec<_> = library
        .native_imports
        .into_iter()
        .map(|i| encode(i, MachineType::ARM64))
        .collect();
    ar_archive_writer::write_import_library(
        writer,
        library.name.as_ref(),
        &exports,
        library.machine.to_ar_machine(),
        false,
        false,
        &native_exports,
    )
}
