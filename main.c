#include <windows.h>

#include <stdbool.h>
#include <stdint.h>
#include <stdio.h>
#include <stdlib.h>
#include <string.h>

#define xucrt_malloc(x) malloc((x))

typedef struct ByteBuffer {
    uint8_t* data;
    size_t size;
} ByteBuffer;

typedef struct FileMove {
    size_t from;
    size_t to;
    size_t size;
} FileMove;

typedef struct PatchReport {
    DWORD pdataRva;
    DWORD pdataOffset;
    DWORD pdataSize;
    FileMove dataMove;
    FileMove sectionHeaderMove;
} PatchReport;

static inline void SetError(char* error, size_t errorCap, const char* msg) {
    _snprintf(error, errorCap, "%s", msg);
}

static bool ReadFileBytes(const char* path, ByteBuffer* out) {
    FILE* f;
    long sz;
    uint8_t* p;

    out->data = NULL;
    out->size = 0;

    f = fopen(path, "rb");
    if (f == NULL) {
        return false;
    }

    fseek(f, 0, SEEK_END);
    sz = ftell(f);
    fseek(f, 0, SEEK_SET);

    p = (uint8_t*)malloc((size_t)sz);
    if (fread(p, 1, (size_t)sz, f) != (size_t)sz) {
        free(p);
        fclose(f);
        return false;
    }

    fclose(f);
    out->data = p;
    out->size = (size_t)sz;
    return true;
}

static inline bool WriteFileBytes(const char* path, const ByteBuffer* data) {
    FILE* f;

    f = fopen(path, "wb");
    if (f == NULL) {
        return false;
    }

    if (fwrite(data->data, 1, data->size, f) != data->size) {
        fclose(f);
        return false;
    }

    fclose(f);
    return true;
}

static bool IsRangeValid(size_t base, size_t size, size_t total) {
    return base <= total && size <= (total - base);
}

static inline bool SectionNameEqualsPdata(const IMAGE_SECTION_HEADER* section) {
    static const char target[IMAGE_SIZEOF_SHORT_NAME] = {'.', 'p', 'd', 'a', 't', 'a', 0, 0};
    return memcmp(section->Name, target, IMAGE_SIZEOF_SHORT_NAME) == 0;
}

static bool RvaToFileOffset(
    DWORD rva,
    const IMAGE_SECTION_HEADER* sections,
    WORD sectionCount,
    size_t fileSize,
    size_t* fileOffset,
    size_t* bytesAvailableInSection) {
    WORD i;
    for (i = 0; i < sectionCount; ++i) {
        const IMAGE_SECTION_HEADER* sec = &sections[i];
        DWORD sectionRva = sec->VirtualAddress;
        DWORD sectionSpan = (sec->Misc.VirtualSize > sec->SizeOfRawData) ? sec->Misc.VirtualSize : sec->SizeOfRawData;
        DWORD delta;
        size_t rawOffset;
        size_t rawBytesRemaining;
        size_t bytesUntilFileEnd;

        if (sectionSpan == 0) {
            continue;
        }

        if (rva < sectionRva || rva - sectionRva >= sectionSpan) {
            continue;
        }

        delta = rva - sectionRva;
        if (delta >= sec->SizeOfRawData) {
            return false;
        }

        rawOffset = (size_t)sec->PointerToRawData + (size_t)delta;
        if (rawOffset > fileSize) {
            return false;
        }

        rawBytesRemaining = (size_t)(sec->SizeOfRawData - delta);
        bytesUntilFileEnd = fileSize - rawOffset;

        *fileOffset = rawOffset;
        *bytesAvailableInSection = (rawBytesRemaining < bytesUntilFileEnd) ? rawBytesRemaining : bytesUntilFileEnd;
        return *bytesAvailableInSection > 0;
    }

    return false;
}

static bool ShiftFileOffset(DWORD* offset, uint64_t length, DWORD removedOffset, DWORD removedSize) {
    uint64_t end = (uint64_t)removedOffset + removedSize;
    uint64_t referencedEnd;

    if (*offset == 0 || removedSize == 0) {
        return true;
    }

    referencedEnd = (uint64_t)*offset + (length != 0 ? length : 1);
    if ((uint64_t)*offset < end && referencedEnd > removedOffset) {
        return false;
    }
    if (*offset >= end) {
        *offset -= removedSize;
    }
    return true;
}

static bool RemovePdataRawData(
    ByteBuffer* image,
    IMAGE_FILE_HEADER* fileHeader,
    IMAGE_DATA_DIRECTORY* directories,
    DWORD directoryCount,
    DWORD sizeOfHeaders,
    DWORD fileAlignment,
    IMAGE_SECTION_HEADER* sections,
    WORD pdataIndex,
    PatchReport* report,
    char* error,
    size_t errorCap) {
    IMAGE_SECTION_HEADER* pdata = &sections[pdataIndex];
    DWORD rawOffset = pdata->PointerToRawData;
    DWORD rawSize = pdata->SizeOfRawData;
    uint64_t virtualEnd = (uint64_t)pdata->VirtualAddress +
        ((pdata->Misc.VirtualSize > rawSize) ? pdata->Misc.VirtualSize : rawSize);
    WORD i;
    DWORD j;

    if (rawSize == 0) {
        return true;
    }
    if (fileAlignment == 0 || rawOffset < sizeOfHeaders ||
        rawOffset % fileAlignment != 0 || rawSize % fileAlignment != 0 ||
        !IsRangeValid(rawOffset, rawSize, image->size)) {
        SetError(error, errorCap, "Invalid .pdata raw data range or alignment.");
        return false;
    }

    for (j = 0; j < directoryCount; ++j) {
        IMAGE_DATA_DIRECTORY* dir = &directories[j];
        uint64_t end = (uint64_t)dir->VirtualAddress + (dir->Size != 0 ? dir->Size : 1);
        if (j != IMAGE_DIRECTORY_ENTRY_EXCEPTION && j != IMAGE_DIRECTORY_ENTRY_SECURITY &&
            dir->VirtualAddress != 0 && dir->VirtualAddress < virtualEnd &&
            end > pdata->VirtualAddress) {
            SetError(error, errorCap, "Another data directory overlaps .pdata.");
            return false;
        }
    }

    if (directoryCount > IMAGE_DIRECTORY_ENTRY_DEBUG) {
        IMAGE_DATA_DIRECTORY* debug = &directories[IMAGE_DIRECTORY_ENTRY_DEBUG];
        if (debug->VirtualAddress != 0 && debug->Size != 0) {
            size_t offset, available;
            DWORD count;
            IMAGE_DEBUG_DIRECTORY* entries;
            if (debug->Size % sizeof(IMAGE_DEBUG_DIRECTORY) != 0 ||
                !RvaToFileOffset(debug->VirtualAddress, sections, fileHeader->NumberOfSections,
                    image->size, &offset, &available) || debug->Size > available) {
                SetError(error, errorCap, "Invalid debug directory.");
                return false;
            }
            entries = (IMAGE_DEBUG_DIRECTORY*)(image->data + offset);
            count = debug->Size / sizeof(IMAGE_DEBUG_DIRECTORY);
            for (j = 0; j < count; ++j) {
                uint64_t debugEnd = (uint64_t)entries[j].AddressOfRawData +
                    (entries[j].SizeOfData != 0 ? entries[j].SizeOfData : 1);
                if (entries[j].AddressOfRawData != 0 &&
                    entries[j].AddressOfRawData < virtualEnd && debugEnd > pdata->VirtualAddress) {
                    SetError(error, errorCap, "Debug data overlaps .pdata.");
                    return false;
                }
                if (!ShiftFileOffset(&entries[j].PointerToRawData, entries[j].SizeOfData, rawOffset, rawSize)) {
                    SetError(error, errorCap, "Debug data overlaps .pdata.");
                    return false;
                }
            }
        }
    }

    if (directoryCount > IMAGE_DIRECTORY_ENTRY_SECURITY) {
        IMAGE_DATA_DIRECTORY* security = &directories[IMAGE_DIRECTORY_ENTRY_SECURITY];
        if ((security->VirtualAddress != 0 && rawSize % 8 != 0 &&
                security->VirtualAddress >= (uint64_t)rawOffset + rawSize) ||
            !ShiftFileOffset(&security->VirtualAddress, security->Size, rawOffset, rawSize)) {
            SetError(error, errorCap, "Certificate table overlaps .pdata or would become unaligned.");
            return false;
        }
    }

    if (fileHeader->PointerToSymbolTable != 0) {
        uint64_t symbolBytes = (uint64_t)fileHeader->NumberOfSymbols * IMAGE_SIZEOF_SYMBOL;
        uint64_t stringOffset = (uint64_t)fileHeader->PointerToSymbolTable + symbolBytes;
        DWORD stringSize;
        if (stringOffset > image->size || !IsRangeValid((size_t)stringOffset, sizeof(DWORD), image->size)) {
            SetError(error, errorCap, "Invalid symbol table.");
            return false;
        }
        memcpy(&stringSize, image->data + (size_t)stringOffset, sizeof(stringSize));
        if (stringSize < sizeof(DWORD) || !IsRangeValid((size_t)stringOffset, stringSize, image->size) ||
            !ShiftFileOffset(&fileHeader->PointerToSymbolTable, symbolBytes + stringSize, rawOffset, rawSize)) {
            SetError(error, errorCap, "Invalid or overlapping symbol table.");
            return false;
        }
    }
    for (i = 0; i < fileHeader->NumberOfSections; ++i) {
        IMAGE_SECTION_HEADER* sec = &sections[i];
        if (i != pdataIndex &&
            !ShiftFileOffset(&sec->PointerToRawData, sec->SizeOfRawData, rawOffset, rawSize)) {
            SetError(error, errorCap, "Another section overlaps .pdata raw data.");
            return false;
        }
        if (!ShiftFileOffset(&sec->PointerToRelocations,
                (uint64_t)sec->NumberOfRelocations * sizeof(IMAGE_RELOCATION), rawOffset, rawSize) ||
            !ShiftFileOffset(&sec->PointerToLinenumbers,
                (uint64_t)sec->NumberOfLinenumbers * sizeof(IMAGE_LINENUMBER), rawOffset, rawSize)) {
            SetError(error, errorCap, "Section metadata overlaps .pdata.");
            return false;
        }
    }

    report->dataMove.from = (size_t)rawOffset + rawSize;
    report->dataMove.to = rawOffset;
    report->dataMove.size = image->size - rawOffset - rawSize;
    memmove(image->data + report->dataMove.to, image->data + report->dataMove.from,
        report->dataMove.size);
    image->size -= rawSize;
    return true;
}

static bool ZeroRvaRange(
    ByteBuffer* image,
    DWORD startRva,
    DWORD size,
    const IMAGE_SECTION_HEADER* sections,
    WORD sectionCount) {
    uint64_t remaining = size;
    DWORD currentRva = startRva;

    while (remaining > 0) {
        size_t fileOffset = 0;
        size_t mappedBytes = 0;
        size_t chunk;
        if (!RvaToFileOffset(currentRva, sections, sectionCount, image->size, &fileOffset, &mappedBytes)) {
            return false;
        }

        chunk = (remaining < mappedBytes) ? (size_t)remaining : mappedBytes;
        memset(image->data + fileOffset, 0, chunk);
        remaining -= chunk;
        currentRva += (DWORD)chunk;
    }

    return true;
}

static bool PatchPe(ByteBuffer* image, PatchReport* report, char* error, size_t errorCap) {
    IMAGE_DOS_HEADER* dos;
    size_t ntOffset;
    DWORD* signature;
    IMAGE_FILE_HEADER* fileHeader;
    size_t optionalOffset;
    WORD* optionalMagic;
    IMAGE_DATA_DIRECTORY* exceptionDir;
    IMAGE_DATA_DIRECTORY* directories;
    DWORD directoryCount;
    DWORD sizeOfHeaders;
    DWORD fileAlignment;
    size_t sectionOffset;
    size_t sectionBytes;
    IMAGE_SECTION_HEADER* sections;
    DWORD exceptionRva;
    DWORD exceptionSize;
    WORD originalSectionCount;
    bool foundPdata;
    WORD i;

    if (image->size < sizeof(IMAGE_DOS_HEADER)) {
        SetError(error, errorCap, "File too small for DOS header.");
        return false;
    }

    dos = (IMAGE_DOS_HEADER*)image->data;
    if (dos->e_magic != IMAGE_DOS_SIGNATURE) {
        SetError(error, errorCap, "Invalid DOS signature.");
        return false;
    }

    if (dos->e_lfanew <= 0) {
        SetError(error, errorCap, "Invalid e_lfanew.");
        return false;
    }

    ntOffset = (size_t)dos->e_lfanew;
    if (!IsRangeValid(ntOffset, sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER), image->size)) {
        SetError(error, errorCap, "Invalid NT header offset.");
        return false;
    }

    signature = (DWORD*)(image->data + ntOffset);
    if (*signature != IMAGE_NT_SIGNATURE) {
        SetError(error, errorCap, "Invalid NT signature.");
        return false;
    }

    fileHeader = (IMAGE_FILE_HEADER*)(image->data + ntOffset + sizeof(DWORD));
    optionalOffset = ntOffset + sizeof(DWORD) + sizeof(IMAGE_FILE_HEADER);

    if (!IsRangeValid(optionalOffset, fileHeader->SizeOfOptionalHeader, image->size)) {
        SetError(error, errorCap, "Optional header exceeds file size.");
        return false;
    }

    if (fileHeader->SizeOfOptionalHeader < sizeof(WORD)) {
        SetError(error, errorCap, "Optional header too small.");
        return false;
    }

    optionalMagic = (WORD*)(image->data + optionalOffset);

    exceptionDir = NULL;
    if (*optionalMagic == IMAGE_NT_OPTIONAL_HDR32_MAGIC) {
        IMAGE_OPTIONAL_HEADER32* opt32;
        if (fileHeader->SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER32)) {
            SetError(error, errorCap, "Optional header too small for PE32.");
            return false;
        }

        opt32 = (IMAGE_OPTIONAL_HEADER32*)(image->data + optionalOffset);
        directories = opt32->DataDirectory;
        directoryCount = opt32->NumberOfRvaAndSizes;
        sizeOfHeaders = opt32->SizeOfHeaders;
        fileAlignment = opt32->FileAlignment;
    } else if (*optionalMagic == IMAGE_NT_OPTIONAL_HDR64_MAGIC) {
        IMAGE_OPTIONAL_HEADER64* opt64;
        if (fileHeader->SizeOfOptionalHeader < sizeof(IMAGE_OPTIONAL_HEADER64)) {
            SetError(error, errorCap, "Optional header too small for PE32+.");
            return false;
        }

        opt64 = (IMAGE_OPTIONAL_HEADER64*)(image->data + optionalOffset);
        directories = opt64->DataDirectory;
        directoryCount = opt64->NumberOfRvaAndSizes;
        sizeOfHeaders = opt64->SizeOfHeaders;
        fileAlignment = opt64->FileAlignment;
    } else {
        SetError(error, errorCap, "Unknown optional header magic.");
        return false;
    }

    if (directoryCount <= IMAGE_DIRECTORY_ENTRY_EXCEPTION ||
        directoryCount > IMAGE_NUMBEROF_DIRECTORY_ENTRIES) {
        SetError(error, errorCap, "Invalid number of data directories.");
        return false;
    }
    exceptionDir = &directories[IMAGE_DIRECTORY_ENTRY_EXCEPTION];

    sectionOffset = optionalOffset + fileHeader->SizeOfOptionalHeader;
    sectionBytes = (size_t)fileHeader->NumberOfSections * sizeof(IMAGE_SECTION_HEADER);
    if (!IsRangeValid(sectionOffset, sectionBytes, image->size)) {
        SetError(error, errorCap, "Section table exceeds file size.");
        return false;
    }
    if (sizeOfHeaders < sectionOffset + sectionBytes) {
        SetError(error, errorCap, "Section table exceeds PE headers.");
        return false;
    }

    sections = (IMAGE_SECTION_HEADER*)(image->data + sectionOffset);

    exceptionRva = exceptionDir->VirtualAddress;
    exceptionSize = exceptionDir->Size;
    if (exceptionRva != 0 && exceptionSize != 0 &&
        !ZeroRvaRange(image, exceptionRva, exceptionSize, sections, fileHeader->NumberOfSections)) {
        SetError(error, errorCap, "Failed to zero exception directory bytes from RVA/size.");
        return false;
    }

    exceptionDir->VirtualAddress = 0;
    exceptionDir->Size = 0;

    originalSectionCount = fileHeader->NumberOfSections;
    foundPdata = false;
    for (i = 0; i < originalSectionCount; ++i) {
        IMAGE_SECTION_HEADER* sec = &sections[i];
        if (SectionNameEqualsPdata(sec)) {
            IMAGE_SECTION_HEADER* previous;
            uint64_t pdataEnd;
            uint64_t previousEnd;
            uint64_t previousSpan;

            report->pdataRva = sec->VirtualAddress;
            report->pdataOffset = sec->PointerToRawData;
            report->pdataSize = sec->SizeOfRawData;

            if (i == 0) {
                SetError(error, errorCap, "Cannot remove .pdata as the first section.");
                return false;
            }

            previous = &sections[i - 1];
            pdataEnd = (uint64_t)sec->VirtualAddress +
                ((sec->Misc.VirtualSize > sec->SizeOfRawData) ? sec->Misc.VirtualSize : sec->SizeOfRawData);
            previousEnd = (uint64_t)previous->VirtualAddress +
                ((previous->Misc.VirtualSize > previous->SizeOfRawData) ?
                    previous->Misc.VirtualSize : previous->SizeOfRawData);
            if (sec->VirtualAddress < previousEnd || pdataEnd > UINT32_MAX) {
                SetError(error, errorCap, "Invalid .pdata virtual address.");
                return false;
            }
            previousSpan = pdataEnd - previous->VirtualAddress;
            if (previousSpan > UINT32_MAX) {
                SetError(error, errorCap, "Section span exceeds PE limits.");
                return false;
            }
            /* Keep the virtual address space contiguous for the Windows loader. */
            if (previousSpan > previous->Misc.VirtualSize) {
                previous->Misc.VirtualSize = (DWORD)previousSpan;
            }

            if (!RemovePdataRawData(image, fileHeader, directories, directoryCount,
                    sizeOfHeaders, fileAlignment, sections, i, report, error, errorCap)) {
                return false;
            }

            if (i + 1 < originalSectionCount) {
                report->sectionHeaderMove.from = sectionOffset + (size_t)(i + 1) * sizeof(IMAGE_SECTION_HEADER);
                report->sectionHeaderMove.to = sectionOffset + (size_t)i * sizeof(IMAGE_SECTION_HEADER);
                report->sectionHeaderMove.size = (size_t)(originalSectionCount - i - 1) * sizeof(IMAGE_SECTION_HEADER);
                memmove(
                    image->data + report->sectionHeaderMove.to,
                    image->data + report->sectionHeaderMove.from,
                    report->sectionHeaderMove.size);
            }

            memset(&sections[originalSectionCount - 1], 0, sizeof(IMAGE_SECTION_HEADER));
            fileHeader->NumberOfSections = (WORD)(originalSectionCount - 1);
            foundPdata = true;
            break;
        }
    }

    if (!foundPdata) {
        SetError(error, errorCap, "No .pdata section found.");
        return false;
    }

    return true;
}

__forceinline static int xmain(int argc, char* argv[]) {
    const char* path;
    ByteBuffer image;
    PatchReport report = {0};
    size_t originalSize;
    char error[256];

    printf("rmpdata (c) 2026 jdp1024.\n\n");

    if (argc != 2) {
        fprintf(stderr, "Usage: rmpdata <pe_file>\n");
        return 1;
    }

    path = argv[1];
    if (!ReadFileBytes(path, &image)) {
        fprintf(stderr, "Failed to read file: %s\n", path);
        return 1;
    }

    originalSize = image.size;
    if (!PatchPe(&image, &report, error, sizeof(error))) {
        fprintf(stderr, "PE patch failed: %s\n", error);
        free(image.data);
        return 1;
    }

    if (!WriteFileBytes(path, &image)) {
        fprintf(stderr, "Failed to write file: %s\n", path);
        free(image.data);
        return 1;
    }

    printf(".pdata: RVA 0x%08lX, file offset 0x%08lX, physical size %lu bytes (0x%lX)\n",
        (unsigned long)report.pdataRva, (unsigned long)report.pdataOffset,
        (unsigned long)report.pdataSize, (unsigned long)report.pdataSize);
    if (report.dataMove.size != 0) {
        printf("Move file data: 0x%zX -> 0x%zX, %zu bytes\n",
            report.dataMove.from, report.dataMove.to, report.dataMove.size);
    }
    if (report.sectionHeaderMove.size != 0) {
        printf("Move section headers: 0x%zX -> 0x%zX, %zu bytes\n",
            report.sectionHeaderMove.from, report.sectionHeaderMove.to, report.sectionHeaderMove.size);
    }
    if (report.dataMove.size == 0 && report.sectionHeaderMove.size == 0) {
        printf("Moves: none\n");
    }
    printf("File size: %zu -> %zu bytes (reduced by %zu bytes)\n",
        originalSize, image.size, originalSize - image.size);
    printf("Patched successfully: %s\n", path);
    free(image.data);
    return 0;
}

#pragma comment(linker, "/entry:xucrt_entry")
#ifdef _DEBUG
#pragma comment(lib, "vcruntimed")
#pragma comment(lib, "ucrtd")
#else
#pragma comment(lib, "vcruntime")
#pragma comment(lib, "ucrt")
#endif
#pragma comment(lib, "kernel32")
#pragma comment(lib, "shell32")

__declspec(noreturn) void __cdecl xucrt_entry(void)
{
    int argc, i;
    LPWSTR *wideArgv = CommandLineToArgvW(GetCommandLineW(), &argc);
    char **argv = NULL;

    argv = (char **)xucrt_malloc(((size_t)argc + 1) * sizeof(*argv));
    for (i = 0; i < argc; i++) {
        int size = WideCharToMultiByte(CP_ACP, 0, wideArgv[i], -1, NULL, 0, NULL, NULL);
        argv[i] = (char *)xucrt_malloc((size_t)size);
        WideCharToMultiByte(CP_ACP, 0, wideArgv[i], -1, argv[i], size, NULL, NULL);
    }
    /* we leave allocated memory (wideArgv, argv and argv[...]) for the OS to clean up */
    exit(xmain(argc, argv));
}
