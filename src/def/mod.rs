use std::io::Error;

use self::parser::Parser;
use crate::{Import, Lookup, MachineType};

mod parser;

/// Options for parsing a `.DEF` file
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ParseOptions {
    add_underscores: bool,
}

impl Default for ParseOptions {
    fn default() -> Self {
        Self {
            add_underscores: true,
        }
    }
}

impl ParseOptions {
    /// Create default parse options
    pub fn new() -> Self {
        Self::default()
    }

    pub(crate) fn should_prefix(self, machine: MachineType, name: &str) -> bool {
        machine == MachineType::I386
            && self.add_underscores
            && !name.starts_with('?')
            && !name.contains('@')
    }

    /// Control whether undecorated export names on `MachineType::I386` are
    /// prefixed with a leading underscore (defaults to `true`).
    ///
    /// Set to `false` to match `dlltool --no-leading-underscore`.
    pub fn add_underscores(mut self, add_underscores: bool) -> Self {
        self.add_underscores = add_underscores;
        self
    }
}

/// Simple .DEF file parser
#[derive(Debug, Clone, Default)]
pub struct ModuleDef {
    pub exports: Vec<ShortExport>,
    pub import_name: String,
    pub image_base: u64,
    pub stack_reserve: u64,
    pub stack_commit: u64,
    pub heap_reserve: u64,
    pub heap_commit: u64,
    pub major_image_version: u32,
    pub minor_image_version: u32,
    pub major_os_version: u32,
    pub minor_os_version: u32,
}

impl ModuleDef {
    /// The DLL name and its public imports, in declaration order.
    pub fn into_imports(self) -> (String, impl Iterator<Item = Import>) {
        let imports = self
            .exports
            .into_iter()
            .filter_map(ShortExport::into_import);
        (self.import_name, imports)
    }

    pub fn parse(def: &str, machine: MachineType) -> Result<ModuleDef, Error> {
        Self::parse_with_options(def, machine, ParseOptions::default())
    }

    pub fn parse_with_options(
        def: &str,
        machine: MachineType,
        options: ParseOptions,
    ) -> Result<ModuleDef, Error> {
        Parser::new(def, machine, options).parse()
    }
}

/// One EXPORTS entry. The import library uses the public symbol, while a
/// linker producing the DLL may also need the internal name.
#[derive(Debug, Clone)]
pub struct ShortExport {
    /// The declared name and lookup before applying PRIVATE and `==`.
    pub import: Import,
    /// The decorated right-hand side of `public = internal`.
    pub internal_name: Option<String>,
    /// The target of `==`, including an empty string, unless superseded by EXPORTAS.
    pub alias_target: Option<String>,
    pub private: bool,
}

impl ShortExport {
    /// Resolve the public import, omitting PRIVATE exports.
    pub fn into_import(self) -> Option<Import> {
        if self.private {
            return None;
        }
        let mut import = self.import;
        // LLVM only overrides the import name for a nonempty target.
        // https://github.com/llvm/llvm-project/blob/d99c71a30/llvm/lib/Object/COFFImportFile.cpp#L723-L729
        if let Some(target) = self.alias_target.filter(|s| !s.is_empty()) {
            if let Lookup::Name { hint, name: _ } | Lookup::BySymbol { hint } = import.lookup {
                import.lookup = Lookup::Alias { target, hint };
            }
        }
        Some(import)
    }
}

#[cfg(test)]
mod test {
    use super::*;
    use crate::ImportKind;

    #[test]
    fn test_module_def_parse() {
        let def = ModuleDef::parse(
            "LIBRARY foo.dll\nEXPORTS\nbar\nbaz DATA\n",
            MachineType::AMD64,
        )
        .unwrap();
        assert_eq!(def.import_name, "foo.dll");
        assert_eq!(def.exports.len(), 2);
        assert_eq!(def.exports[0].import.symbol, "bar");
        assert_eq!(def.exports[0].import.kind, ImportKind::Function);
        assert_eq!(def.exports[1].import.symbol, "baz");
        assert_eq!(def.exports[1].import.kind, ImportKind::Data);
    }

    #[test]
    fn test_module_def_parse_i386_default_adds_underscores() {
        let def = ModuleDef::parse(
            "LIBRARY foo.dll\nEXPORTS\nfoo\next = internal\n@fast\n?cpp\nstd@4\n",
            MachineType::I386,
        )
        .unwrap();
        assert_eq!(def.exports.len(), 5);
        assert_eq!(def.exports[0].import.symbol, "_foo");
        assert_eq!(def.exports[0].internal_name, None);
        assert_eq!(def.exports[1].import.symbol, "_ext");
        assert_eq!(def.exports[1].internal_name.as_deref(), Some("_internal"));
        assert_eq!(def.exports[2].import.symbol, "@fast");
        assert_eq!(def.exports[3].import.symbol, "?cpp");
        assert_eq!(def.exports[4].import.symbol, "std@4");
    }

    #[test]
    fn test_module_def_parse_i386_without_underscores() {
        let def = ModuleDef::parse_with_options(
            "LIBRARY foo.dll\nEXPORTS\nfoo\next = internal\n@fast\n?cpp\nstd@4\n",
            MachineType::I386,
            ParseOptions::new().add_underscores(false),
        )
        .unwrap();
        assert_eq!(def.exports.len(), 5);
        assert_eq!(def.exports[0].import.symbol, "foo");
        assert_eq!(def.exports[0].internal_name, None);
        assert_eq!(def.exports[1].import.symbol, "ext");
        assert_eq!(def.exports[1].internal_name.as_deref(), Some("internal"));
        assert_eq!(def.exports[2].import.symbol, "@fast");
        assert_eq!(def.exports[3].import.symbol, "?cpp");
        assert_eq!(def.exports[4].import.symbol, "std@4");
    }

    #[test]
    fn test_module_def_parse_amd64_ignores_add_underscores() {
        let input = "LIBRARY foo.dll\nEXPORTS\nfoo\n";
        for add_underscores in [true, false] {
            let def = ModuleDef::parse_with_options(
                input,
                MachineType::AMD64,
                ParseOptions::new().add_underscores(add_underscores),
            )
            .unwrap();
            assert_eq!(def.exports.len(), 1);
            assert_eq!(def.exports[0].import.symbol, "foo");
        }
    }
}
