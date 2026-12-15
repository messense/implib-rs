use std::io::Error;

use self::parser::Parser;
use crate::MachineType;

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
    /// Decoration applied when parsing the exports. For hand-built definitions,
    /// disable underscore insertion if the names are already DLL export names.
    pub parse_options: ParseOptions,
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

/// COFF short export
#[derive(Debug, Clone)]
pub struct ShortExport {
    /// The name of the export as specified in the .def file or on the command
    /// line, i.e. "foo" in "/EXPORT:foo", and "bar" in "/EXPORT:foo=bar"
    pub name: String,
    /// The external, exported name. Only non-empty when export renaming is in
    /// effect, i.e. "foo" in "/EXPORT:foo=bar".
    pub ext_name: Option<String>,
    /// The real, mangled symbol name from the object file.
    pub symbol_name: String,
    /// Creates a weak alias. This is the name of the weak aliasee. In a .def
    /// file, this is "baz" in "EXPORTS\nfoo = bar == baz".
    pub alias_target: String,
    pub ordinal: u16,
    pub no_name: bool,
    pub data: bool,
    pub private: bool,
    pub constant: bool,
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn test_module_def_parse() {
        let def = ModuleDef::parse(
            "LIBRARY foo.dll\nEXPORTS\nbar\nbaz DATA\n",
            MachineType::AMD64,
        )
        .unwrap();
        assert_eq!(def.import_name, "foo.dll");
        assert_eq!(def.exports.len(), 2);
        assert_eq!(def.exports[0].name, "bar");
        assert!(!def.exports[0].data);
        assert_eq!(def.exports[1].name, "baz");
        assert!(def.exports[1].data);
    }

    #[test]
    fn test_module_def_parse_i386_default_adds_underscores() {
        let def = ModuleDef::parse(
            "LIBRARY foo.dll\nEXPORTS\nfoo\next = internal\n@fast\n?cpp\nstd@4\n",
            MachineType::I386,
        )
        .unwrap();
        assert_eq!(def.exports.len(), 5);
        assert_eq!(def.exports[0].name, "_foo");
        assert_eq!(def.exports[0].ext_name, None);
        assert_eq!(def.exports[1].name, "_internal");
        assert_eq!(def.exports[1].ext_name.as_deref(), Some("_ext"));
        assert_eq!(def.exports[2].name, "@fast");
        assert_eq!(def.exports[3].name, "?cpp");
        assert_eq!(def.exports[4].name, "std@4");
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
        assert_eq!(def.exports[0].name, "foo");
        assert_eq!(def.exports[0].ext_name, None);
        assert_eq!(def.exports[1].name, "internal");
        assert_eq!(def.exports[1].ext_name.as_deref(), Some("ext"));
        assert_eq!(def.exports[2].name, "@fast");
        assert_eq!(def.exports[3].name, "?cpp");
        assert_eq!(def.exports[4].name, "std@4");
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
            assert_eq!(def.exports[0].name, "foo");
        }
    }
}
