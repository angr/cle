from __future__ import annotations

import io
import struct
import unittest

import cle


def _build_pe64_with_tls(image_base: int, adjacent_dword: int, is_dll: bool = False) -> bytes:
    """Build a minimal valid x86_64 PE32+ image with an IMAGE_TLS_DIRECTORY64 and an adjacent .data global."""
    e_lfanew = 0x80
    characteristics = 0x2022 if is_dll else 0x0022  # EXECUTABLE_IMAGE | LARGE_ADDRESS_AWARE (| DLL)

    dos_hdr = bytearray(e_lfanew)
    dos_hdr[0:2] = b"MZ"
    struct.pack_into("<I", dos_hdr, 0x3C, e_lfanew)

    # COFF File Header (20 bytes): Machine=AMD64 (0x8664), NumberOfSections=2, SizeOfOptionalHeader=0xF0
    coff_hdr = struct.pack("<HHIIIHH", 0x8664, 2, 0, 0, 0, 0xF0, characteristics)

    # PE32+ Optional Header (240 bytes = 112 standard/windows + 16 * 8 data directories)
    opt_hdr = bytearray(0xF0)
    struct.pack_into("<HBBIIIII", opt_hdr, 0, 0x20B, 14, 0, 0x200, 0x200, 0, 0x1000, 0x1000)
    struct.pack_into("<QII", opt_hdr, 24, image_base, 0x1000, 0x200)
    struct.pack_into("<HHHHHHIIIIHH", opt_hdr, 40, 6, 0, 0, 0, 6, 0, 0, 0x3000, 0x200, 0, 3, 0x0160)
    struct.pack_into("<QQQQII", opt_hdr, 72, 0x100000, 0x1000, 0x100000, 0x1000, 0, 16)
    # Data Directory[9] = IMAGE_DIRECTORY_ENTRY_TLS at RVA 0x2020, size 40 (sizeof(IMAGE_TLS_DIRECTORY64))
    struct.pack_into("<II", opt_hdr, 112 + 9 * 8, 0x2020, 40)

    # Section 1: .text @ RVA 0x1000 (file offset 0x200)
    sec_text = struct.pack("<8sIIIIIIHHI", b".text\x00\x00\x00", 0x10, 0x1000, 0x200, 0x200, 0, 0, 0, 0, 0x60000020)
    # Section 2: .data @ RVA 0x2000 (file offset 0x400)
    sec_data = struct.pack("<8sIIIIIIHHI", b".data\x00\x00\x00", 0x60, 0x2000, 0x200, 0x400, 0, 0, 0, 0, 0xC0000040)

    headers = bytes(dos_hdr) + b"PE\x00\x00" + coff_hdr + bytes(opt_hdr) + sec_text + sec_data
    assert len(headers) <= 0x200
    headers_padded = headers.ljust(0x200, b"\x00")

    text_raw = b"\xc3".ljust(0x200, b"\x00")

    # .data layout (RVA 0x2000):
    #   +0x00 (RVA 0x2000): DWORD _tls_index (initialized to 0xAAAAAAAA)
    #   +0x04 (RVA 0x2004): DWORD adjacent_global (must NOT be clobbered by 8-byte pack_word!)
    #   +0x10 (RVA 0x2010): 8-byte TLS template raw data
    #   +0x20 (RVA 0x2020): IMAGE_TLS_DIRECTORY64 (40 bytes)
    data_raw = bytearray(0x200)
    struct.pack_into("<II", data_raw, 0x00, 0xAAAAAAAA, adjacent_dword)
    struct.pack_into("<Q", data_raw, 0x10, 0x1122334455667788)
    struct.pack_into(
        "<QQQQII",
        data_raw,
        0x20,
        image_base + 0x2010,  # StartAddressOfRawData
        image_base + 0x2018,  # EndAddressOfRawData
        image_base + 0x2000,  # AddressOfIndex (_tls_index)
        0,  # AddressOfCallBacks
        0,  # SizeOfZeroFill
        0,  # Characteristics
    )

    return headers_padded + text_raw + bytes(data_raw)


class TestPETlsIndexDword(unittest.TestCase):  # pylint: disable=missing-class-docstring,no-self-use
    def test_pe64_tls_index_writes_dword_without_clobbering_adjacent_data(self):
        main_bytes = _build_pe64_with_tls(0x140000000, 0xDEADBEEF, is_dll=False)
        dll_bytes = _build_pe64_with_tls(0x180000000, 0xCAFEBABE, is_dll=True)

        ld = cle.Loader(
            io.BytesIO(main_bytes),
            auto_load_libs=False,
            force_load_libs=[io.BytesIO(dll_bytes)],
        )

        main_obj = ld.main_object
        assert isinstance(main_obj, cle.PE)
        dll_objs = [obj for obj in ld.all_pe_objects if obj is not main_obj]
        assert len(dll_objs) == 1
        dll_obj = dll_objs[0]

        assert main_obj.tls_module_id == 0
        assert dll_obj.tls_module_id == 1
        assert main_obj.tls_index_address is not None
        assert dll_obj.tls_index_address is not None

        # _tls_index is always a 32-bit DWORD even on PE32+ (64-bit), so +4 must remain intact
        assert ld.memory.unpack_word(main_obj.tls_index_address, size=4) == 0
        assert ld.memory.unpack_word(main_obj.tls_index_address + 4, size=4) == 0xDEADBEEF

        assert ld.memory.unpack_word(dll_obj.tls_index_address, size=4) == 1
        assert ld.memory.unpack_word(dll_obj.tls_index_address + 4, size=4) == 0xCAFEBABE
