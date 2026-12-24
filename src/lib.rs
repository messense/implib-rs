#[cfg(any(feature = "msvc", feature = "gnu"))]
use std::io::{Error, Seek, Write};

/// Parse .DEF file
pub mod def;
/// GNU binutils flavored import library
#[cfg(feature = "gnu")]
mod gnu;
/// MSVC flavored import library
#[cfg(feature = "msvc")]
mod msvc;

#[cfg(any(feature = "msvc", feature = "gnu"))]
use crate::def::ModuleDef;

/// Machine types
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
#[repr(u16)]
pub enum MachineType {
    /// Intel 386
    I386 = 0x014c,
    /// ARM Thumb-2 Little-Endian
    ARMNT = 0x01c4,
    /// AMD64 (K8)
    AMD64 = 0x8664,
    ARM64 = 0xaa64,
    /// ARM64EC (Emulation Compatible)
    ARM64EC = 0xa641,
    /// ARM64X (Mixed ARM64 and ARM64EC)
    ARM64X = 0xa64e,
}

/// Import library flavor
#[cfg(any(feature = "msvc", feature = "gnu"))]
#[derive(Debug, Clone, Copy)]
pub enum Flavor {
    /// MSVC short import library
    Msvc,
    /// GNU(MinGW) import library
    Gnu,
}

/// The symbol an import library provides and how the loader resolves it.
/// Use borrowed names when the caller already owns the strings.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Import<S = String> {
    /// Decorated linker symbol, without the import pointer prefix `__imp_`.
    pub symbol: S,
    pub kind: ImportKind,
    pub lookup: Lookup<S>,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ImportKind {
    Function,
    Data,
    /// MSVC treats CONSTANT as a distinct import type. GNU only checks
    /// whether DATA was also specified when deciding to emit a jump stub.
    Constant {
        data: bool,
    },
}

#[cfg(any(feature = "gnu", feature = "msvc"))]
impl ImportKind {
    fn is_data(self) -> bool {
        matches!(self, Self::Data | Self::Constant { data: true })
    }
}

/// How the Windows loader resolves an import.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Lookup<S = String> {
    /// Use the format's default spelling for this symbol. For example,
    /// MSVC imports the ARM64EC function `#foo` from the DLL as `foo`.
    BySymbol { hint: Option<u16> },
    /// The exact DLL export name and the optional ordinal hint.
    Name { name: S, hint: Option<u16> },
    /// A .def `==` target. MSVC can reuse an existing import as a weak alias;
    /// GNU encodes a matching ordinal directly in the alias's import tables.
    Alias { target: S, hint: Option<u16> },
    /// Look up the ordinal without emitting a hint/name entry.
    Ordinal(u16),
}

/// Windows import library generator.
#[cfg(any(feature = "msvc", feature = "gnu"))]
#[derive(Debug, Clone)]
pub struct ImportLibrary<S = String> {
    name: S,
    machine: MachineType,
    flavor: Flavor,
    imports: Vec<Import<S>>,
    native_imports: Vec<Import<S>>,
    #[cfg_attr(not(feature = "gnu"), allow(dead_code))]
    gnu_import_id: Option<u128>,
}

#[cfg(any(feature = "msvc", feature = "gnu"))]
impl ImportLibrary {
    /// Parse a module definition and build its import library.
    pub fn new(def: &str, machine: MachineType, flavor: Flavor) -> Result<Self, Error> {
        let def = ModuleDef::parse(def, machine)?;
        Ok(Self::from_def(def, machine, flavor))
    }

    /// Combine the ARM64EC and native ARM64 exports in an ARM64X library.
    pub fn new_arm64x(def: &str, native_def: &str, flavor: Flavor) -> Result<Self, Error> {
        let def = ModuleDef::parse(def, MachineType::ARM64EC)?;
        let native_def = ModuleDef::parse(native_def, MachineType::ARM64)?;
        let (name, imports) = def.into_imports();
        let (_, native) = native_def.into_imports();
        Ok(Self::from_arm64x_imports(name, flavor, imports, native))
    }

    /// Build an import library from a parsed module definition.
    pub fn from_def(def: ModuleDef, machine: MachineType, flavor: Flavor) -> Self {
        let (name, imports) = def.into_imports();
        Self::from_imports(name, machine, flavor, imports)
    }
}

#[cfg(any(feature = "msvc", feature = "gnu"))]
impl<S: AsRef<str> + Into<String>> ImportLibrary<S> {
    /// Use already resolved symbols and DLL lookup names verbatim.
    ///
    /// For example, to import an i386 stdcall function exported without its
    /// argument size (as with `dlltool --kill-at`), use `_foo@4` for the symbol
    /// and `foo` for the DLL lookup name.
    pub fn from_imports(
        name: S,
        machine: MachineType,
        flavor: Flavor,
        imports: impl IntoIterator<Item = Import<S>>,
    ) -> Self {
        Self {
            name,
            machine,
            flavor,
            imports: imports.into_iter().collect(),
            native_imports: Vec::new(),
            gnu_import_id: None,
        }
    }

    /// Supply the ARM64EC and native ARM64 imports of a hybrid library.
    pub fn from_arm64x_imports(
        name: S,
        flavor: Flavor,
        imports: impl IntoIterator<Item = Import<S>>,
        native: impl IntoIterator<Item = Import<S>>,
    ) -> Self {
        let mut library = Self::from_imports(name, MachineType::ARM64X, flavor, imports);
        library.native_imports = native.into_iter().collect();
        library
    }

    /// Give a GNU import library distinct internal symbols and archive member names.
    ///
    /// By default these names derive from the DLL name. When linking multiple
    /// import libraries for the same DLL, a linker can bind an import to a
    /// different library's descriptor and omit it from the final import table.
    /// Assign a distinct ID to each library in the link, even when two libraries
    /// list identical exports. For reproducible builds, derive it from stable
    /// inputs such as the producer identity and the DLL name.
    ///
    /// The DLL name and exported symbols are unchanged. MSVC ignores this option.
    #[must_use]
    pub fn with_gnu_import_id(mut self, id: u128) -> Self {
        self.gnu_import_id = Some(id);
        self
    }

    /// Get import library name
    pub fn import_name(&self) -> &str {
        self.name.as_ref()
    }

    /// Write out the import library
    pub fn write_to<W: Write + Seek>(self, writer: &mut W) -> Result<(), Error> {
        fn check_name(name: &str, kind: &str) -> Result<(), Error> {
            if name.contains('\0') {
                return Err(Error::new(
                    std::io::ErrorKind::InvalidInput,
                    format!("{kind} contains null byte"),
                ));
            }
            Ok(())
        }
        check_name(self.name.as_ref(), "DLL name")?;
        for import in self.imports.iter().chain(&self.native_imports) {
            if import.symbol.as_ref().is_empty() {
                return Err(Error::new(
                    std::io::ErrorKind::InvalidInput,
                    "empty linker symbol",
                ));
            }
            check_name(import.symbol.as_ref(), "linker symbol")?;
            match &import.lookup {
                Lookup::Name { name, hint: _ } => check_name(name.as_ref(), "DLL export name")?,
                Lookup::Alias { target, hint: _ } => check_name(target.as_ref(), "alias target")?,
                Lookup::BySymbol { hint: _ } | Lookup::Ordinal(_) => {}
            }
        }
        match self.flavor {
            #[cfg(feature = "msvc")]
            Flavor::Msvc => msvc::write_import_library(self, writer),
            #[cfg(not(feature = "msvc"))]
            Flavor::Msvc => Err(Error::new(
                std::io::ErrorKind::Unsupported,
                "MSVC import library unsupported, enable 'msvc' feature to use it",
            )),
            #[cfg(feature = "gnu")]
            Flavor::Gnu => gnu::write_import_library(self, writer),
            #[cfg(not(feature = "gnu"))]
            Flavor::Gnu => Err(Error::new(
                std::io::ErrorKind::Unsupported,
                "GNU import library unsupported, enable 'gnu' feature to use it",
            )),
        }
    }
}
