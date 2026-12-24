# implib-rs

[![CI](https://github.com/messense/implib-rs/workflows/CI/badge.svg)](https://github.com/messense/implib-rs/actions?query=workflow%3ACI)
[![Crates.io](https://img.shields.io/crates/v/implib.svg)](https://crates.io/crates/implib)
[![docs.rs](https://docs.rs/implib/badge.svg)](https://docs.rs/implib/)

Generate Windows import library from module definition file in Rust.

## Installation

Add it to your `Cargo.toml`:

```toml
[dependencies]
implib = "0.8"
```

## Quoted names in `.def` files

Always close double-quoted names. For example, `renamed EXPORTAS "exported name"`
uses `renamed` as the linker symbol and `exported name` as the DLL lookup name.
If the closing quote is missing, implib reports `unterminated quoted string`.
If the file ends immediately after `EXPORTAS`, it reports `expected EXPORTAS target`.

This is intentionally stricter than [LLVM 20.1.8](https://github.com/llvm/llvm-project/blob/llvmorg-20.1.8/llvm/lib/Object/COFFModuleDefinition.cpp#L107-L111)
and [LLVM main](https://github.com/llvm/llvm-project/blob/main/llvm/lib/Object/COFFModuleDefinition.cpp#L107-L111).
LLVM splits at the next double quote without checking whether it found one.
If no closing quote follows, `llvm-dlltool` can silently include the rest of the
file, including the next export, in the DLL lookup name.

## License

This work is released under the MIT license. A copy of the license is provided in the [LICENSE](./LICENSE) file.
