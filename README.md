# rmpdata

`rmpdata` is a Windows console utility that removes the `.pdata` exception section from a PE executable.

It updates PE directories and references, moves remaining section data and headers, and preserves the executable's overlay and other metadata where possible.

## Note

I wrote this program to reduce exe file size for my own use. It is **NOT** a general tool.

Any executable file that uses exception data/unwind information will **NOT** work after its `.pdata` section is removed.

## Build

In a Visual Studio developer shell, run:

```cmd
nmake
```

This produces `rmpdata.exe`.

## Usage

```cmd
rmpdata.exe <pe_file>
```

The file is patched in place. The tool reports the removed section, adjusted file ranges, and new file size.
