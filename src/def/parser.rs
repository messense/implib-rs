use std::io::{Error, ErrorKind};
use std::iter::Peekable;
use std::str::CharIndices;

use super::{ModuleDef, ParseOptions, ShortExport};
use crate::{Import, ImportKind, Lookup, MachineType};

type Result<T> = std::result::Result<T, Error>;

#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
enum TokenKind {
    #[default]
    Unknown,
    Eof,
    Identifier,
    UnterminatedString,
    Comma,
    Equal,
    EqualEqual,
    KwBase,
    KwConstant,
    KwData,
    KwExports,
    KwExportAs,
    KwHeapsize,
    KwLibrary,
    KwName,
    KwNoname,
    KwPrivate,
    KwStacksize,
    KwVersion,
}

#[derive(Debug, Clone, PartialEq, Eq)]
struct Token<'a> {
    kind: TokenKind,
    value: Option<&'a str>,
}

impl<'a> Token<'a> {
    fn unwrap_value(&self) -> &'a str {
        self.value.expect("token value missing")
    }
}

#[derive(Debug)]
struct Lexer<'a> {
    text: &'a str,
    chars: Peekable<CharIndices<'a>>,
}

impl<'a> Lexer<'a> {
    pub fn new(text: &'a str) -> Self {
        Lexer {
            text,
            chars: text.char_indices().peekable(),
        }
    }
}

impl<'a> Iterator for Lexer<'a> {
    type Item = Token<'a>;

    fn next(&mut self) -> Option<Self::Item> {
        if let Some((i, c)) = self.chars.find(|&(_, c)| !c.is_whitespace()) {
            match c {
                '\0' => Some(Token {
                    kind: TokenKind::Eof,
                    value: None,
                }),
                ';' => {
                    for (_, next_c) in self.chars.by_ref() {
                        if next_c == '\n' {
                            break;
                        }
                    }
                    self.next()
                }
                '=' => match self.chars.next_if(|&x| x.1 == '=').map(|x| x.1) {
                    Some(_) => Some(Token {
                        kind: TokenKind::EqualEqual,
                        value: Some("=="),
                    }),
                    None => Some(Token {
                        kind: TokenKind::Equal,
                        value: Some("="),
                    }),
                },
                ',' => Some(Token {
                    kind: TokenKind::Comma,
                    value: Some(","),
                }),
                '"' => {
                    let start = i + 1;
                    match self.chars.find(|&(_, c)| c == '"') {
                        Some((end, _)) => Some(Token {
                            kind: TokenKind::Identifier,
                            value: Some(&self.text[start..end]),
                        }),
                        None => Some(Token {
                            kind: TokenKind::UnterminatedString,
                            value: None,
                        }),
                    }
                }
                _ => {
                    let mut end = i + c.len_utf8();
                    while let Some((j, next_c)) = self.chars.next_if(|&(_, c)| {
                        !matches!(c, '=' | ',' | ';' | '\r' | '\n' | ' ' | '\t' | '\x0B')
                    }) {
                        end = j + next_c.len_utf8();
                    }
                    let word = self.text[i..end].trim_end();
                    let kind = match word {
                        "BASE" => TokenKind::KwBase,
                        "CONSTANT" => TokenKind::KwConstant,
                        "DATA" => TokenKind::KwData,
                        "EXPORTS" => TokenKind::KwExports,
                        "EXPORTAS" => TokenKind::KwExportAs,
                        "HEAPSIZE" => TokenKind::KwHeapsize,
                        "LIBRARY" => TokenKind::KwLibrary,
                        "NAME" => TokenKind::KwName,
                        "NONAME" => TokenKind::KwNoname,
                        "PRIVATE" => TokenKind::KwPrivate,
                        "STACKSIZE" => TokenKind::KwStacksize,
                        "VERSION" => TokenKind::KwVersion,
                        _ => TokenKind::Identifier,
                    };
                    Some(Token {
                        kind,
                        value: Some(word),
                    })
                }
            }
        } else {
            Some(Token {
                kind: TokenKind::Eof,
                value: None,
            })
        }
    }
}

#[derive(Debug)]
pub struct Parser<'a> {
    lexer: Lexer<'a>,
    stack: Vec<Token<'a>>,
    def: ModuleDef,
    machine: MachineType,
    options: ParseOptions,
}

impl<'a> Parser<'a> {
    pub fn new(text: &'a str, machine: MachineType, options: ParseOptions) -> Self {
        Parser {
            lexer: Lexer::new(text),
            stack: Vec::new(),
            def: ModuleDef::default(),
            options,
            machine,
        }
    }

    pub fn parse(mut self) -> Result<ModuleDef> {
        loop {
            let eof = self.parse_one()?;
            if eof {
                break;
            }
        }
        Ok(self.def)
    }

    fn parse_one(&mut self) -> Result<bool> {
        let token = self.read()?;
        match token.kind {
            TokenKind::Eof => return Ok(true),
            TokenKind::KwExports => loop {
                let next = self.read()?;
                if next.kind != TokenKind::Identifier {
                    self.stack.push(next);
                    return Ok(false);
                }
                let export = self.parse_export(next.unwrap_value())?;
                self.def.exports.push(export);
            },
            TokenKind::KwHeapsize => {
                let (reserve, commit) = self.parse_numbers()?;
                self.def.heap_reserve = reserve;
                self.def.heap_commit = commit;
            }
            TokenKind::KwStacksize => {
                let (reserve, commit) = self.parse_numbers()?;
                self.def.stack_reserve = reserve;
                self.def.stack_commit = commit;
            }
            TokenKind::KwLibrary | TokenKind::KwName => {
                let (name, image_base) = self.parse_name()?;
                self.def.import_name = name;
                self.def.image_base = image_base;
            }
            TokenKind::KwVersion => {
                let (major, minor) = self.parse_version()?;
                self.def.major_image_version = major;
                self.def.minor_image_version = minor;
            }
            _ => {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!("unknown directive: {}", token.unwrap_value()),
                ))
            }
        }
        Ok(false)
    }

    fn read_export_target(&mut self) -> Result<&'a str> {
        let token = self.read()?;
        if token.kind != TokenKind::Identifier {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("expected export target, found {:?}", token.kind),
            ));
        }
        let target = token.unwrap_value();
        if target == "@" {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "missing export target before @",
            ));
        }
        Ok(target)
    }

    fn parse_export(&mut self, name: &str) -> Result<ShortExport> {
        let token = self.read()?;
        let internal_name = if token.kind == TokenKind::Equal {
            let target = self.read_export_target()?;
            Some(target)
        } else {
            self.stack.push(token);
            None
        };

        // A bare export is a public function imported by name, with no weak
        // alias or ordinal. Only NONAME makes the ordinal the lookup key.
        // As in LLVM, repeated flags stay set and later assignments overwrite
        // earlier ones. The parser does not require unique modifiers.
        // https://github.com/llvm/llvm-project/blob/09c2b7c35/llvm/lib/Object/COFFModuleDefinition.cpp#L244-L289
        let mut alias_target = None;
        let mut lookup = Lookup::BySymbol { hint: None };
        let mut data = false;
        let mut constant = false;
        let mut private = false;
        loop {
            let token = self.read()?;
            if let Some(suffix) = token.value.and_then(|s| s.strip_prefix('@')) {
                let digits = if suffix.is_empty() {
                    let token = self.read()?;
                    let Some(value) = token.value else {
                        return Err(Error::new(
                            ErrorKind::InvalidInput,
                            format!("expected ordinal, found {:?}", token.kind),
                        ));
                    };
                    value
                } else if suffix.bytes().all(|b| b.is_ascii_digit()) {
                    suffix
                } else {
                    // A fastcall name such as @foo@4 starts the next export.
                    self.stack.push(token);
                    break;
                };
                let number = digits.parse().map_err(|error| {
                    Error::new(
                        ErrorKind::InvalidInput,
                        format!("invalid ordinal {digits}: {error}"),
                    )
                })?;
                let token = self.read()?;
                let noname = token.kind == TokenKind::KwNoname;
                if !noname {
                    self.stack.push(token);
                }
                lookup = if noname || matches!(lookup, Lookup::Ordinal(_)) {
                    Lookup::Ordinal(number)
                } else {
                    Lookup::BySymbol { hint: Some(number) }
                };
                continue;
            }

            match token.kind {
                TokenKind::KwData => {
                    data = true;
                }
                TokenKind::KwConstant => {
                    constant = true;
                }
                TokenKind::KwPrivate => {
                    private = true;
                }
                TokenKind::KwExportAs => {
                    // LLVM takes the final token literally, even a keyword like DATA.
                    let target = self.read()?.value.ok_or_else(|| {
                        Error::new(ErrorKind::InvalidInput, "expected EXPORTAS target")
                    })?;
                    if let Lookup::BySymbol { hint } = lookup {
                        if !target.is_empty() {
                            lookup = Lookup::Name {
                                name: target.to_owned(),
                                hint,
                            };
                            alias_target = None;
                        }
                    }
                    break;
                }
                TokenKind::EqualEqual => {
                    let target = self.read_export_target()?;
                    alias_target = Some(target);
                    // Skipped mingw i386 handling
                    // See https://github.com/llvm/llvm-project/blob/09c2b7c35af8c4bad39f03e9f60df8bd07323028/llvm/lib/Object/COFFModuleDefinition.cpp#L282-L283
                }
                _ => {
                    self.stack.push(token);
                    break;
                }
            }
        }

        let kind = if constant {
            ImportKind::Constant { data }
        } else if data {
            ImportKind::Data
        } else {
            ImportKind::Function
        };
        let decorate = |name: &str| {
            if self.options.should_prefix(self.machine, name) {
                format!("_{name}")
            } else {
                name.to_owned()
            }
        };
        let symbol = decorate(name);
        // Retain the DLL spelling when adding an i386 linker prefix.
        if symbol != name {
            if let Lookup::BySymbol { hint } = lookup {
                lookup = Lookup::Name {
                    name: name.to_owned(),
                    hint,
                };
            }
        }
        Ok(ShortExport {
            import: Import {
                symbol,
                kind,
                lookup,
            },
            internal_name: internal_name.map(decorate),
            alias_target: alias_target.map(str::to_owned),
            private,
        })
    }

    // HEAPSIZE/STACKSIZE reserve[,commit]
    fn parse_numbers(&mut self) -> Result<(u64, u64)> {
        let reserve = self.read_as_int()?;
        let token = self.read()?;
        if token.kind != TokenKind::Comma {
            self.stack.push(token);
            return Ok((reserve, 0));
        }
        let commit = self.read_as_int()?;
        Ok((reserve, commit))
    }

    // NAME outputPath [BASE=address]
    fn parse_name(&mut self) -> Result<(String, u64)> {
        let mut name = String::new();
        let token = self.read()?;
        if token.kind == TokenKind::Identifier {
            name = token.unwrap_value().to_string();
        } else {
            self.stack.push(token);
            return Ok((name, 0));
        }
        let token = self.read()?;
        if token.kind == TokenKind::KwBase {
            let token = self.read()?;
            if token.kind != TokenKind::Equal {
                return Err(Error::new(
                    ErrorKind::InvalidInput,
                    format!("expected equal, found: {:?}", token.kind),
                ));
            }
            let base = self.read_as_int()?;
            Ok((name, base))
        } else {
            self.stack.push(token);
            Ok((name, 0))
        }
    }

    // VERSION major[.minor]
    fn parse_version(&mut self) -> Result<(u32, u32)> {
        let token = self.read()?;
        if token.kind != TokenKind::Identifier {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("expected identifier, found: {:?}", token.kind),
            ));
        }
        let value = token.unwrap_value();
        match value.split_once('.') {
            Some((major, minor)) => {
                let major = major
                    .parse::<u32>()
                    .map_err(|_| Error::new(ErrorKind::InvalidInput, "expected integer"))?;
                let minor = minor
                    .parse::<u32>()
                    .map_err(|_| Error::new(ErrorKind::InvalidInput, "expected integer"))?;
                Ok((major, minor))
            }
            None => {
                let major = value
                    .parse::<u32>()
                    .map_err(|_| Error::new(ErrorKind::InvalidInput, "expected integer"))?;
                Ok((major, 0))
            }
        }
    }

    fn read(&mut self) -> Result<Token<'a>> {
        if let Some(token) = self.stack.pop() {
            return Ok(token);
        }
        let token = self.lexer.next().expect("unexpected EOF");
        if token.kind == TokenKind::UnterminatedString {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                "unterminated quoted string",
            ));
        }
        Ok(token)
    }

    fn read_as_int(&mut self) -> Result<u64> {
        let token = self.read()?;
        if token.kind != TokenKind::Identifier {
            return Err(Error::new(
                ErrorKind::InvalidInput,
                format!("expected identifier, found: {:?}", token.kind),
            ));
        }
        token
            .unwrap_value()
            .parse()
            .map_err(|_| Error::new(ErrorKind::InvalidInput, "expected integer"))
    }
}

#[cfg(test)]
mod test {
    use super::*;

    #[test]
    fn export_as() {
        let def = ModuleDef::parse(
            r#"EXPORTS
                renamed EXPORTAS exported_name
                next @5 DATA == other EXPORTAS "exact name"
                hidden PRIVATE EXPORTAS secret
                ordinal @7 NONAME EXPORTAS ignored
                fallback == alias EXPORTAS ""
                constant CONSTANT EXPORTAS DATA"#,
            MachineType::AMD64,
        )
        .unwrap();
        assert_eq!(def.exports.len(), 6);
        let imports: Vec<_> = def.into_imports().1.collect();
        assert_eq!(imports.len(), 5);
        assert_eq!(imports[0].symbol, "renamed");
        assert_eq!(
            imports[0].lookup,
            Lookup::Name {
                name: "exported_name".into(),
                hint: None
            }
        );
        assert_eq!(imports[1].symbol, "next");
        assert_eq!(imports[1].kind, ImportKind::Data);
        assert_eq!(
            imports[1].lookup,
            Lookup::Name {
                name: "exact name".into(),
                hint: Some(5)
            }
        );
        assert_eq!(imports[2].lookup, Lookup::Ordinal(7));
        assert_eq!(
            imports[3].lookup,
            Lookup::Alias {
                target: "alias".into(),
                hint: None
            }
        );
        assert_eq!(imports[4].kind, ImportKind::Constant { data: false });
        assert_eq!(
            imports[4].lookup,
            Lookup::Name {
                name: "DATA".into(),
                hint: None
            }
        );
    }

    #[test]
    fn export_as_syntax() {
        let missing = ModuleDef::parse("EXPORTS foo EXPORTAS", MachineType::AMD64).unwrap_err();
        assert_eq!(missing.kind(), ErrorKind::InvalidInput);
        assert_eq!(missing.to_string(), "expected EXPORTAS target");
        let trailing =
            ModuleDef::parse("EXPORTS foo EXPORTAS bar DATA", MachineType::AMD64).unwrap_err();
        assert_eq!(trailing.kind(), ErrorKind::InvalidInput);
        let def =
            ModuleDef::parse("EXPORTS foo \"EXPORTAS\" exportas", MachineType::AMD64).unwrap();
        assert_eq!(def.exports.len(), 3);
        assert_eq!(def.exports[1].import.symbol, "EXPORTAS");
        assert_eq!(def.exports[2].import.symbol, "exportas");
    }

    #[test]
    fn test_export_ordinals() {
        let def = ModuleDef::parse(
            "EXPORTS\nfoo @10 NONAME\nbar @ 11\n@fast@4\nzero @0\nagain @1 NONAME @2\n",
            MachineType::AMD64,
        )
        .unwrap();
        let lookups: Vec<_> = def.exports.into_iter().map(|e| e.import.lookup).collect();
        assert_eq!(
            lookups,
            [
                Lookup::Ordinal(10),
                Lookup::BySymbol { hint: Some(11) },
                Lookup::BySymbol { hint: None },
                Lookup::BySymbol { hint: Some(0) },
                Lookup::Ordinal(2),
            ]
        );

        for ordinal in ["@65536", "@ 65536"] {
            let input = format!("EXPORTS foo {ordinal}\n");
            let err = ModuleDef::parse(&input, MachineType::AMD64).unwrap_err();
            assert_eq!(err.kind(), ErrorKind::InvalidInput);
        }
    }

    #[test]
    fn quoted_identifiers() {
        let def = ModuleDef::parse(r#"LIBRARY " foo.dll ""#, MachineType::AMD64).unwrap();
        assert_eq!(def.import_name, " foo.dll ");

        for input in [
            r#"LIBRARY "foo.dll"#,
            r#"LIBRARY foo BASE="42"#,
            r#"VERSION "1.2"#,
            r#"EXPORTS "foo"#,
            r#"EXPORTS foo = "bar"#,
            r#"EXPORTS foo == "bar"#,
            "EXPORTS foo EXPORTAS \"bar\nnext_export",
            r#"EXPORTS foo "@7"#,
            r#"EXPORTS foo @ "7"#,
        ] {
            let error = ModuleDef::parse(input, MachineType::AMD64).expect_err(input);
            assert_eq!(error.kind(), ErrorKind::InvalidInput, "{input}: {error}");
            assert_eq!(error.to_string(), "unterminated quoted string", "{input}");
        }
    }

    #[test]
    fn test_export_name_delimiters() {
        let err = ModuleDef::parse("EXPORTS foo == == bar", MachineType::AMD64).unwrap_err();
        assert_eq!(err.kind(), ErrorKind::InvalidInput);

        for input in [
            "foo=bar==baz",
            "foo = bar == baz",
            "foo  =  bar  ==  baz",
            "foo\x0c = bar == baz",
        ] {
            let def = ModuleDef::parse(&format!("EXPORTS {input}"), MachineType::AMD64)
                .unwrap_or_else(|err| panic!("{input}: {err}"));
            assert_eq!(def.exports.len(), 1, "{input}: {:?}", def.exports);
            let export = &def.exports[0];
            assert_eq!(export.internal_name.as_deref(), Some("bar"), "{input}");
            assert_eq!(export.import.symbol, "foo", "{input}");
            assert_eq!(export.alias_target.as_deref(), Some("baz"), "{input}");
        }
    }

    #[test]
    fn test_lexer() {
        let mut lexer = Lexer::new(r#"NAME foo.dll"#);
        assert_eq!(
            lexer.next(),
            Some(Token {
                kind: TokenKind::KwName,
                value: Some("NAME"),
            })
        );
        assert_eq!(
            lexer.next(),
            Some(Token {
                kind: TokenKind::Identifier,
                value: Some("foo.dll"),
            })
        );
        assert_eq!(
            lexer.next(),
            Some(Token {
                kind: TokenKind::Eof,
                value: None,
            })
        );

        let mut lexer = Lexer::new("");
        assert_eq!(
            lexer.next(),
            Some(Token {
                kind: TokenKind::Eof,
                value: None,
            })
        );

        let mut lexer = Lexer::new("\0");
        assert_eq!(
            lexer.next(),
            Some(Token {
                kind: TokenKind::Eof,
                value: None,
            })
        );

        let mut lexer = Lexer::new(r#"=,=="CODE"BASE;"#);
        assert_eq!(
            lexer.next(),
            Some(Token {
                kind: TokenKind::Equal,
                value: Some("="),
            })
        );
        assert_eq!(
            lexer.next(),
            Some(Token {
                kind: TokenKind::Comma,
                value: Some(","),
            })
        );
        assert_eq!(
            lexer.next(),
            Some(Token {
                kind: TokenKind::EqualEqual,
                value: Some("=="),
            })
        );
        assert_eq!(
            lexer.next(),
            Some(Token {
                kind: TokenKind::Identifier,
                value: Some("CODE"),
            })
        );
        assert_eq!(
            lexer.next(),
            Some(Token {
                kind: TokenKind::KwBase,
                value: Some("BASE"),
            })
        );
        assert_eq!(
            lexer.next(),
            Some(Token {
                kind: TokenKind::Eof,
                value: None,
            })
        );
    }

    #[test]
    fn test_parser() {
        Parser::new("", MachineType::AMD64, ParseOptions::default())
            .parse()
            .unwrap();

        let def = Parser::new("NAME foo", MachineType::AMD64, ParseOptions::default())
            .parse()
            .unwrap();
        assert_eq!(def.import_name, "foo");

        let def = Parser::new(
            "LIBRARY foo.dll",
            MachineType::AMD64,
            ParseOptions::default(),
        )
        .parse()
        .unwrap();
        assert_eq!(def.import_name, "foo.dll");

        let def = Parser::new(
            ";\n; comment\nLIBRARY foo.dll",
            MachineType::AMD64,
            ParseOptions::default(),
        )
        .parse()
        .unwrap();
        assert_eq!(def.import_name, "foo.dll");

        let def = Parser::new(
            r#";
; Definition file of python310.dll
; Automatic generated by gendef
; written by Kai Tietz 2008
;
LIBRARY "python310.dll"
EXPORTS
PyAIter_Check
PyArg_Parse
PyByteArray_Type DATA
PyBytesIter_Type DATA"#,
            MachineType::AMD64,
            ParseOptions::default(),
        )
        .parse()
        .unwrap();
        assert_eq!(def.import_name, "python310.dll");
        assert_eq!(def.exports.len(), 4);
        assert_eq!(def.exports[0].import.symbol, "PyAIter_Check");
        assert_eq!(def.exports[0].import.kind, ImportKind::Function);
        assert_eq!(def.exports[1].import.symbol, "PyArg_Parse");
        assert_eq!(def.exports[1].import.kind, ImportKind::Function);
        assert_eq!(def.exports[2].import.symbol, "PyByteArray_Type");
        assert_eq!(def.exports[2].import.kind, ImportKind::Data);
        assert_eq!(def.exports[3].import.symbol, "PyBytesIter_Type");
        assert_eq!(def.exports[3].import.kind, ImportKind::Data);
    }

    #[test]
    fn test_parser_with_bad_input() {
        Parser::new(
            " \u{b}EXPORTS D \u{b}===",
            MachineType::AMD64,
            ParseOptions::default(),
        )
        .parse()
        .unwrap_err();
        Parser::new("EXPORTS 8= @", MachineType::AMD64, ParseOptions::default())
            .parse()
            .unwrap_err();
    }
}
