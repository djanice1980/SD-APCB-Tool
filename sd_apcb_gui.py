#!/usr/bin/env python3
"""
APCB Memory Mod Tool (GUI) v2.1.0
===================================
GUI for analyzing and modifying handheld device BIOS files
to support 16GB/32GB/64GB memory configurations.

Supported devices:
  - Steam Deck (LCD & OLED) — 16GB/32GB
  - ASUS ROG Ally / Ally X — 16GB/32GB/64GB

Auto-detects device type from firmware contents.

Requirements:
  - Python 3.8+ (tkinter included with standard Python on Windows)

Usage: python sd_apcb_gui.py
"""

import os, sys, re, struct, hashlib, datetime, lzma, zlib, base64
from dataclasses import dataclass, field
from enum import Enum, IntEnum
from typing import List, Optional, Tuple, Dict
from pathlib import Path
import tkinter as tk
from tkinter import ttk, filedialog, messagebox, scrolledtext


class DeviceType(str, Enum):
    """Supported device types."""
    STEAM_DECK = 'steam_deck'
    ROG_ALLY = 'rog_ally'
    ROG_ALLY_X = 'rog_ally_x'
    AUTO = 'auto'


class SteamDeckVariant(str, Enum):
    """Steam Deck sub-variants (LCD vs OLED)."""
    LCD = 'lcd'
    OLED = 'oled'
    UNKNOWN = 'unknown'


class MemoryTarget(IntEnum):
    """Supported memory target sizes in GB."""
    GB_16 = 16
    GB_32 = 32
    GB_64 = 64


APP_TITLE = "SD APCB Memory Mod Tool"
APP_VERSION = "2.1.0"

# Steam Deck firmware filename prefixes for LCD vs OLED variant detection
SD_LCD_PREFIX = 'F7A'     # Jupiter (LCD)
SD_OLED_PREFIX = 'F7G'    # Galileo (OLED)

# Resolved chip counts per Steam Deck variant
VARIANT_CHIP_COUNTS = {
    SteamDeckVariant.LCD: 4,
    SteamDeckVariant.OLED: 2,
    SteamDeckVariant.UNKNOWN: (2, 4),
}

APCB_MAGIC = b'APCB'
APCB_MAGIC_MOD = b'QPCB'
APCB_CHECKSUM_OFFSET = 16
MEMG_MAGIC = b'MEMG'
TOKN_MAGIC = b'TOKN'
PSPG_MAGIC = b'PSPG'
LP5_SPD_MAGIC  = bytes([0x23, 0x11, 0x13, 0x0E])
LP5X_SPD_MAGIC = bytes([0x23, 0x11, 0x15, 0x0E])
ALL_SPD_MAGICS = (LP5_SPD_MAGIC, LP5X_SPD_MAGIC)
SPD_ENTRY_SEPARATOR = bytes([0x12, 0x34, 0x56, 0x78])
# SPD byte offsets relative to entry magic
SPD_BYTE_DENSITY = 4; SPD_BYTE_ADDRESSING = 5; SPD_BYTE_PKG_TYPE = 6; SPD_BYTE_OPTIONAL = 7
SPD_BYTE_MODULE_ORG = 12; SPD_BYTE_BUS_WIDTH = 13; SPD_BYTE_TCKMIN = 18
SPD_BYTE_TAAMIN = 24; SPD_BYTE_TRCDMIN = 26; SPD_BYTE_TRPABMIN = 27; SPD_BYTE_TRPPBMIN = 28
SPD_MTB_PS = 125  # Medium Time Base in picoseconds
MEMORY_CONFIGS = {
    16: {'name': '16GB', 'byte6': 0x95, 'byte12': 0x02},
    32: {'name': '32GB', 'byte6': 0xB5, 'byte12': 0x0A},
    64: {'name': '64GB', 'byte6': 0xF5, 'byte12': 0x49},
}
# Speed profiles — maps MT/s rate to tCK byte value
# Formula: MT/s = 2000 / (tCK_byte * MTB_ns), where MTB_ns = 0.125
SPEED_PROFILES = {
    8000: {'name': '8000 MT/s', 'tCK': 0x02},
    5333: {'name': '5333 MT/s', 'tCK': 0x03},
    4000: {'name': '4000 MT/s', 'tCK': 0x04},
    3200: {'name': '3200 MT/s', 'tCK': 0x05},
}

def speed_from_tck(tck_byte: int) -> str:
    """Convert tCK byte to speed dropdown label, or 'Custom'."""
    for mts, prof in SPEED_PROFILES.items():
        if prof['tCK'] == tck_byte:
            return prof['name']
    return 'Custom'

def tck_from_speed(speed_str: str) -> Optional[int]:
    """Convert speed label to tCK byte, or None for Custom."""
    for mts, prof in SPEED_PROFILES.items():
        if prof['name'] == speed_str:
            return prof['tCK']
    return None

MODULE_DENSITY_MAP = {
    'MT62F512M32D2DR': '16GB', 'MT62F768M32D2DR': '24GB',
    'MT62F1G64D4BS': '32GB', 'MT62F1G64D4AH': '32GB', 'MT62F1G32D4DR': '32GB',
    'MT62F2G64D8AJ': '32GB', 'MT62F2G64D8': '32GB',
    'K3KL3L30CM': '32GB', 'K3LKCKC0BM': '32GB',
    'K3LKBKB0BM': '16GB', 'K3LK7K70BM': '16GB',
    # LPDDR5X modules
    'MT62F1G32D2DS': '16GB', 'MT62F768M32D2DS': '24GB',
    'MT62F1536M32D4DS': '32GB', 'MT62F2G32D4DS': '32GB',
    'MT62F4G32D8DV': '64GB',
    'K3KL8L80CM': '16GB', 'K3KLALA0CM': '64GB',
    'H58G56BK7BX': '16GB', 'H58GE6AK8BX': '32GB', 'H58G66BK8HX': '16GB',
}
MANUFACTURER_IDS = {0x2C: 'Micron', 0xCE: 'Samsung', 0xAD: 'SK Hynix', 0x01: 'Samsung'}
# Known module name prefixes — used for prefix dropdown in GUI editor
# Format: (prefix, display_label) — dropdown shows label, value uses prefix only
MODULE_NAME_PREFIXES = [
    ('MT6', 'MT6 - Micron'),
    ('K3K', 'K3K - Samsung'),
    ('K3L', 'K3L - Samsung'),
    ('H58', 'H58 - SK Hynix'),
    ('H9H', 'H9H - SK Hynix'),
    ('SEC', 'SEC - Samsung'),
    ('SAM', 'SAM - Samsung'),
]
MODULE_PREFIX_LABELS = [label for _, label in MODULE_NAME_PREFIXES]
MODULE_PREFIX_MAP = {label: prefix for prefix, label in MODULE_NAME_PREFIXES}
MODULE_LABEL_MAP = {prefix: label for prefix, label in MODULE_NAME_PREFIXES}

# Screen replacement data (Steam Deck LCD, BIOS F7A0108 to F7A0133)
#
# The panel settings are in the embedded controller (EC) firmware. The BIOS
# image holds two copies. Offsets below are relative to the start of a copy.
BVDT_MAGIC = b'$BVDT$'
EC_COPIES = (0x00000, 0x40000)
EC_CODE = (0x02000, 0x1F7FE)        # Range covered by the EC checksum
EC_CHECKSUM = 0x1F7FE               # u16 big-endian, sum of the bytes in EC_CODE
EC_PANEL_INIT = 0x06E55             # 5-byte records: register, u32 value
# Valve's stock EC versions, by SHA-256 of EC_CODE plus its checksum. The screen
# data is identical in all of them. These three bytes in the code move:
# (BIOS version, display type, EDID address, EDID length limit)
EC_STOCK = {
    '62be9742fbf75582e413b5828337a5aa466223acd6083fd231cc4b587b628348':
        ('F7A0108', 0x0F09F, 0x0F129, 0x0F159),
    '5a2852f183a31918abe553c0bf6fdd3849362d3e4cff8d02108fc551110b298b':
        ('F7A0110', 0x0F10F, 0x0F199, 0x0F1C9),
    'c50f56e7109a68d944b301ba36582bdd86fb20f018c577075afcb76e8cac6857':
        ('F7A0113', 0x0F146, 0x0F1F1, 0x0F221),
    '5e3ec8ff3d59af5c152867d79436a6c844546eecd00c7aebd8d0ff8526962fd8':
        ('F7A0115', 0x0F1AA, 0x0F255, 0x0F285),
    '4a605f688afe23977bcbf008b5a11d34e75e722520f5fd597bfde5b0630f2523':
        ('F7A0116', 0x0F1E1, 0x0F28C, 0x0F2BC),
    '9be1dd9f1938534e3a68006012dd4480043c8b98e80f35d602a0a29b870c5d2c':
        ('F7A0119', 0x0F20F, 0x0F2BA, 0x0F2EA),
    'a917b0a10563aaa46e6f028b811d46e2a00d9eba3482c34fd64142662502daa0':
        ('F7A0120', 0x0F20F, 0x0F2BA, 0x0F2EA),
    '16f94eb058458d0ba9b63e9c8f7466316ff06d3674c5b61017ce70b3c7bb5451':
        ('F7A0121', 0x0F287, 0x0F332, 0x0F362),
    '433aa6cb4956392197eee2fe39d8eefe6cff8b0ca078315cd8b8184f23de732b':
        ('F7A0131', 0x0F2BC, 0x0F367, 0x0F397),
    '73793df93cb95234bb14fec96315b43d7cf60a4f4cc80b73c1562f96c519b34e':
        ('F7A0133', 0x0F2D2, 0x0F37D, 0x0F3AD),
}

# ec_patches: bytes written to both copies
# ec_panel_init: panel startup records. The vendors store the values big-endian
#     in the first copy and little-endian in the second, so this does too.
# ec_code: display type, EDID address and EDID length limit (None = keep)
# ec_sha256: expected result for each F7A0133 copy, from the vendor's firmware
SCREEN_PROFILES = {
    'deckhd': {
        'name': 'DeckHD 1200p',
        'description': 'IPS LCD, 1200x1920 @ 60Hz (16:10)',
        'version_tag': 'DeckHD',
        'ec_patches': {
            0x068ED: '11040140010000000221',  # EDID
            0x068FD: 'E2EE91A3544C99260F5054',  # EDID
            0x0691B: 'B83BB06440802870281422045F97',  # EDID
            0x06932: '4465636B48442D31323030700A',  # EDID
            0x06964: 'D510010F',  # end of EDID, link settings
            0x069AF: 'B0A104A228',  # panel timing
            0x069BB: '28A700A880A907AA12',  # panel timing
            0x069CB: '14',  # panel timing
        },
        'ec_code': ('01', None, None),
        'ec_panel_init': [
            (0xAA, 0x000003E8), (0x6C, 0x00FF5115), (0x6C, 0x002C5315), (0x6C, 0x00005515),
            (0x6C, 0x00001105), (0xAA, 0x00000050), (0x6C, 0x00002905), (0xAA, 0x00000014),
            (0x6C, 0x00003515), (0xFF, 0x00000000),
        ],
        'ec_sha256': (
            '7a7b9d4a765d44a06d048106769770d35f6c59652a4b0ff3ff896df858f0a957',
            '20fd78dbe28719231119d144f475357f6ca3cd8fbd4a1ca5451d93d57bc96983',
        ),
    },
    'decksight': {
        'name': 'DeckSight OLED',
        'description': 'AMOLED, 1080x1920 @ 60/80Hz (16:9)',
        'version_tag': 'DS',
        'ec_patches': {
            0x068ED: (
                '126F01500100000001230104A509107817B974AE503DB7230B4F5100000001010101010101010101'
                '010101010101EE37388C40802470200882005AA0'),  # EDID
            0x06932: '4465636B5369676874',  # EDID
            0x06942: '00',  # EDID
            0x06954: '00',  # EDID
            0x06963: '01E410010A100282110014',  # end of EDID, link settings
            0x069AF: '38A104A288A300A401A500A618A700A880A907AA14AB00AC01AD00AE0FAF009D50B00CB144',  # panel timing
            0x07DCF: '00',  # EDID with HDR data
            0x07DD6: (
                '00126F01500100000001230104A509107817B974AE503DB7230B4F51000000010101010101010101'
                '01010101010101EE37388C40802470200882005AA00000001E000000FC004465636B53696768740A'
                '20202000000000000000000000000000000000000000000000000000000000000000000000000001'
                'E402030B00E60605016A6A0000000000000000000000000000000000000000000000000000000000'
                '00000000000000000000000000000000000000000000000000000000000000000000000000000000'
                '00000000000000000000000000000000000000000000000000000000000000000000000000000000'
                '00000000000000002A'),  # EDID with HDR data
        },
        'ec_code': ('01', '7DCF', 'FF'),
        'ec_panel_init': [
            (0x70, 0x00A5A59C), (0x6C, 0x00000339), (0x6C, 0x00001105), (0xAA, 0x0000003C),
            (0x6C, 0x00034815), (0x6C, 0x00695315), (0x70, 0x00000951), (0x70, 0x00000000),
            (0x6C, 0x00000639), (0x6C, 0x00003405), (0x70, 0x00100044), (0x6C, 0x00000339),
            (0x6C, 0x00003505), (0x6C, 0x00000107), (0x6C, 0x00000007), (0x70, 0x005A5AFD),
            (0x6C, 0x00000339), (0x6C, 0x00029F15), (0x70, 0x003000ED), (0x6C, 0x00000339),
            (0x6C, 0x00019F15), (0x70, 0x000010B4), (0x70, 0x00001003), (0x6C, 0x00000639),
            (0x6C, 0x00002905), (0xFF, 0x00000000),
        ],
        'ec_sha256': (
            '2be75ed37d2e106bb128a2b84824a725eec2c52978ad0902f4f7d7d15cd86a5e',
            'eca59f5b6af7635378035db417543276d051e840ab4ab049d08f9c510110c5f4',
        ),
    },
}

# Device profiles
DEVICE_PROFILES = {
    'steam_deck': {'name': 'Steam Deck', 'memory_targets': (16, 32), 'chip_count': (2, 4)},
    'rog_ally': {'name': 'ROG Ally', 'memory_targets': (16, 32, 64), 'chip_count': 4},
    'rog_ally_x': {'name': 'ROG Ally X', 'memory_targets': (16, 32, 64), 'chip_count': 4},
}

def _is_pe_firmware(data: bytes) -> bool:
    """Check if data starts with PE/MZ header (firmware update package, not raw SPI)."""
    return len(data) >= 2 and data[:2] == b'MZ'

def _pe_output_error(data: bytes, output_path: str) -> Optional[str]:
    """Return an error message if output_path is wrong for a .fd package, else None.

    A .fd stays a PE update package after patching. Saved as .bin it looks like
    a raw SPI image: writing it with a programmer, or wrapping it in a second
    update package, bricks the device. See issue #48.
    """
    if not _is_pe_firmware(data) or output_path.lower().endswith('.fd'):
        return None
    return ("The input is a firmware update package (.fd), so the output must also be .fd.\n"
            "This tool does not convert .fd files to raw SPI images. A .fd saved as .bin\n"
            "bricks the device if it is written with a programmer.\n"
            "To make a file for a programmer, start from a raw SPI dump of your own chip.")


# An ASUS BIOS download is an update header followed by the chip image
ASUS_CAPSULE_GUID = bytes.fromhex('8ba63c4a2377fb48803d578cc1fec44d')
ASUS_HEADER_NOTE = (
    "ASUS download: its update header is skipped. A modified file is saved without it,\n"
    "as a raw chip image. It does not contain your device's serial number, so a dump of\n"
    "your own chip is the safer starting point.")


def _strip_asus_header(data: bytes) -> bytes:
    """Return the chip image from an ASUS BIOS download, or `data` if it is not one.

    Written to the chip with the header, everything is shifted by its size and the
    device does not start. Raises ValueError if the layout is not the known one.
    """
    if data[:16] != ASUS_CAPSULE_GUID:
        return data
    header_size, _, total_size = struct.unpack_from('<III', data.ljust(28, b'\0'), 16)
    image = data[header_size:]
    # The AMD processor looks for this signature at 0x20000 in the chip
    if (total_size != len(data) or len(image) & (len(image) - 1)
            or image[0x20000:0x20004] != b'\xaa\x55\xaa\x55'):
        raise ValueError("This ASUS BIOS file is damaged or has an unknown layout")
    return image


ALLY_DEVICES = ('rog_ally', 'rog_ally_x')
# The capacity setting ASUS uses for each chip, from RC71L 342/343 and RC72LA 312/313.
# It is not always the real capacity: MT62F1536M32D4DS is a 24 GB set.
ALLY_STOCK_GB = {
    'H58G56BK7BX068': 16,
    'H58GE6AK8BX104': 32,
    'K3KL8L80CM-MGCT': 16,
    'K3LKBKB0BM-MGCP': 16,
    'MT62F1536M32D4DS-026': 32,
    'MT62F1G32D2DS-026 WT': 16,
    'MT62F1G32D4DR-031 WT': 32,
    'MT62F2G32D4DS-026 WT': 32,
    'MT62F512M32D2DR-031': 16,
    'MT62F768M32D2DS-026': 16,
}


def _ally_restore_error(entries, indices) -> Optional[str]:
    """Return an error message if ASUS's setting is not known for every chip, else None."""
    unknown = [f"[{i + 1}] {entries[i].module_name or '(no name)'}" for i in indices
               if i < len(entries) and entries[i].module_name not in ALLY_STOCK_GB]
    if not unknown:
        return None
    return ("ASUS's setting is not known for: " + ', '.join(unknown) + ".\n"
            "To go back to stock, write your original BIOS backup to the chip instead.")

def detect_device(data: bytes) -> str:
    """Auto-detect device type from firmware contents."""
    has_memg_80, has_pspg_memg_c0, has_pspg_memg_c8 = False, False, False
    for magic in [APCB_MAGIC, APCB_MAGIC_MOD]:
        pos = 0
        while pos < len(data) - 32:
            idx = data.find(magic, pos)
            if idx == -1: break
            header = data[idx:idx+32]
            ds = struct.unpack_from('<I', header, 8)[0]
            if ds > 0x100000 or ds < 16: pos = idx + 1; continue
            if idx + 0x84 <= len(data):
                if data[idx+0x80:idx+0x84] == MEMG_MAGIC: has_memg_80 = True
                elif data[idx+0x80:idx+0x84] == PSPG_MAGIC:
                    if idx + 0xC4 <= len(data) and data[idx+0xC0:idx+0xC4] == MEMG_MAGIC:
                        has_pspg_memg_c0 = True
                    if idx + 0xCC <= len(data) and data[idx+0xC8:idx+0xCC] == MEMG_MAGIC:
                        has_pspg_memg_c8 = True
            pos = idx + 1
    if has_memg_80: return 'steam_deck'
    elif has_pspg_memg_c8: return 'rog_ally_x'
    elif has_pspg_memg_c0: return 'rog_ally'
    return 'unknown'

def detect_steam_deck_variant(data: bytes, filename: Optional[str] = None) -> str:
    """Detect Steam Deck sub-variant (LCD vs OLED) using a 3-tier strategy.

    Tier 1: Filename prefix — F7A = LCD (Jupiter), F7G = OLED (Galileo)
    Tier 2: Firmware content — codename string scan
    Tier 3: Returns 'unknown' (caller should prompt user or show dropdown)
    """
    # Tier 1: Filename prefix
    if filename:
        basename = os.path.basename(filename).upper()
        if basename.startswith(SD_LCD_PREFIX):
            return SteamDeckVariant.LCD
        if basename.startswith(SD_OLED_PREFIX):
            return SteamDeckVariant.OLED

    # Tier 2: Codename string scan (Galileo = OLED, Jupiter = LCD)
    if b'Galileo' in data or b'GALILEO' in data:
        return SteamDeckVariant.OLED
    if b'Jupiter' in data or b'JUPITER' in data:
        return SteamDeckVariant.LCD

    # Tier 3: Unknown
    return SteamDeckVariant.UNKNOWN

# SPD byte field constants (JEDEC SPD4.1.2.M-2 / LPDDR5 layout)
SPD_MTB_PS = 125  # Medium Time Base in picoseconds
_DIE_DENSITY_MAP = {0x4: '4Gb', 0xB: '6Gb', 0x5: '8Gb', 0x8: '12Gb', 0x6: '16Gb', 0x9: '24Gb', 0x7: '32Gb'}
_DIE_COUNT_MAP = {0: 1, 1: 2, 2: 4, 3: 8}
_DEV_WIDTH_MAP = {0: 'x4', 1: 'x8', 2: 'x16', 3: 'x32'}

def _decode_spd_fields(spd: bytes) -> dict:
    """Decode LPDDR5/LPDDR5X SPD bytes into human-readable fields."""
    if len(spd) < 29: return {}
    b4, b5, b6 = spd[SPD_BYTE_DENSITY], spd[SPD_BYTE_ADDRESSING], spd[SPD_BYTE_PKG_TYPE]
    b12, b13 = spd[SPD_BYTE_MODULE_ORG], spd[SPD_BYTE_BUS_WIDTH]
    return {
        'die_density': _DIE_DENSITY_MAP.get(b4 & 0x0F, '?'),
        'die_count': _DIE_COUNT_MAP.get((b6 >> 4) & 0x07, 0),
        'ranks': ((b12 >> 3) & 0x07) + 1,
        'dev_width': _DEV_WIDTH_MAP.get(b12 & 0x07, '?'),
        'bus_width': {0: 8, 1: 16, 2: 32, 3: 64}.get(b13 & 0x07, 0),
        'row_bits': ((b5 >> 3) & 0x07) + 12,
        'col_bits': (b5 & 0x07) + 9,
        'bank_groups': {0: 1, 1: 2, 2: 4}.get((b4 >> 4) & 0x03, 0),
        'banks_per_group': {0: 4, 1: 8, 2: 16}.get((b4 >> 6) & 0x03, 0),
        'tCK_byte': spd[SPD_BYTE_TCKMIN],
        'tAA_ns': round(spd[SPD_BYTE_TAAMIN] * SPD_MTB_PS / 1000, 2),
        'tRCD_ns': round(spd[SPD_BYTE_TRCDMIN] * SPD_MTB_PS / 1000, 2),
        'tRPAB_ns': round(spd[SPD_BYTE_TRPABMIN] * SPD_MTB_PS / 1000, 2),
        'tRPPB_ns': round(spd[SPD_BYTE_TRPPBMIN] * SPD_MTB_PS / 1000, 2),
    }

@dataclass
class SPDEntry:
    offset_in_apcb: int; offset_in_file: int; spd_bytes: bytes
    module_name: str = ''; manufacturer: str = ''; density_guess: str = ''
    byte6: int = 0; byte12: int = 0; config_id: int = 0; mfr_flag: int = 0; mem_type: str = 'LPDDR5'
    module_name_offset: int = -1; module_name_field_len: int = 0
    # Decoded SPD fields
    die_density: str = ''; die_count: int = 0; ranks: int = 0; dev_width: str = ''
    bus_width: int = 0; row_bits: int = 0; col_bits: int = 0
    bank_groups: int = 0; banks_per_group: int = 0
    tCK_byte: int = 0
    tAA_ns: float = 0.0; tRCD_ns: float = 0.0; tRPAB_ns: float = 0.0; tRPPB_ns: float = 0.0

@dataclass
class APCBBlock:
    offset: int; data_size: int; total_size: int; checksum_byte: int
    checksum_valid: bool; content_type: str
    spd_entries: List[SPDEntry] = field(default_factory=list)
    @property
    def is_memg(self): return self.content_type == 'MEMG'

def calculate_apcb_checksum(block_data: bytes) -> int:
    total = 0
    for i, b in enumerate(block_data):
        if i == APCB_CHECKSUM_OFFSET: continue
        total = (total + b) & 0xFF
    return (0x100 - total) & 0xFF

def verify_apcb_checksum(block_data: bytes) -> bool:
    return calculate_apcb_checksum(block_data) == block_data[APCB_CHECKSUM_OFFSET]

def find_apcb_blocks(data: bytes) -> List[APCBBlock]:
    blocks, found = [], set()
    for magic in [APCB_MAGIC, APCB_MAGIC_MOD]:
        pos = 0
        while pos < len(data) - 32:
            idx = data.find(magic, pos)
            if idx == -1: break
            if idx in found: pos = idx + 1; continue
            found.add(idx)
            header = data[idx:idx+32]
            ds = struct.unpack_from('<I', header, 8)[0]
            ts = struct.unpack_from('<I', header, 12)[0]
            cb = header[16]
            if ds > 0x100000 or ds < 16 or ts > 0x100000: pos = idx+1; continue
            ct = 'UNKNOWN'
            if idx+0x84 < len(data):
                if data[idx+0x80:idx+0x84] == MEMG_MAGIC: ct = 'MEMG'
                elif data[idx+0x80:idx+0x84] == TOKN_MAGIC: ct = 'TOKN'
            if ct == 'UNKNOWN':
                for alt_off in [0xC0, 0xC8]:
                    if idx+alt_off+4 < len(data):
                        if data[idx+alt_off:idx+alt_off+4] == MEMG_MAGIC: ct = 'MEMG'; break
                        elif data[idx+alt_off:idx+alt_off+4] == TOKN_MAGIC: ct = 'TOKN'; break
            cv = verify_apcb_checksum(data[idx:idx+ds]) if idx+ds <= len(data) else False
            block = APCBBlock(idx, ds, ts, cb, cv, ct)
            if ct == 'MEMG': block.spd_entries = parse_spd_entries(data, idx, ds)
            blocks.append(block)
            pos = idx + 1
    blocks.sort(key=lambda b: b.offset)
    return blocks

def parse_spd_entries(data: bytes, apcb_offset: int, apcb_size: int) -> List[SPDEntry]:
    entries, apcb = [], data[apcb_offset:apcb_offset+apcb_size]
    raw = []
    for spd_magic, mt in [(LP5_SPD_MAGIC, 'LPDDR5'), (LP5X_SPD_MAGIC, 'LPDDR5X')]:
        pos = 0
        while pos < len(apcb):
            idx = apcb.find(spd_magic, pos)
            if idx == -1 or idx+16 > len(apcb): break
            raw.append((idx, mt)); pos = idx + 1
    raw.sort(key=lambda x: x[0])
    for idx, mt in raw:
        spd_len = min(128, len(apcb) - idx)
        spd = apcb[idx:idx+spd_len]
        e = SPDEntry(idx, apcb_offset+idx, spd, byte6=spd[6] if len(spd) > 6 else 0, byte12=spd[12] if len(spd) > 12 else 0, mem_type=mt)
        # Decode detailed SPD fields
        fields = _decode_spd_fields(spd)
        if fields:
            for k, v in fields.items():
                if hasattr(e, k): setattr(e, k, v)
        for j in range(idx, min(idx+0x200, len(apcb)-20)):
            if apcb[j:j+3] in [b'MT6', b'K3K', b'K3L', b'SEC', b'SAM', b'H9H', b'H58']:
                end = j
                while end < min(j+30, len(apcb)) and 0x20 <= apcb[end] < 0x7F: end += 1
                e.module_name = apcb[j:end].decode('ascii', errors='replace').strip()
                e.module_name_offset = apcb_offset + j
                e.module_name_field_len = end - j
                mfr_off = end + 2
                if mfr_off < len(apcb): e.manufacturer = MANUFACTURER_IDS.get(apcb[mfr_off], f'0x{apcb[mfr_off]:02X}')
                break
        for prefix, density in MODULE_DENSITY_MAP.items():
            if prefix in e.module_name: e.density_guess = density; break
        ss = max(0, idx-48)
        si = apcb[ss:idx].find(SPD_ENTRY_SEPARATOR)
        if si >= 0:
            ha = ss + si; hdr = apcb[ha:idx]
            if len(hdr) >= 12: e.mfr_flag = struct.unpack_from('<H', hdr, 8)[0]; e.config_id = struct.unpack_from('<H', hdr, 10)[0]
        entries.append(e)
    return entries

def detect_current_config(blocks: List[APCBBlock]) -> str:
    """Determine if firmware SPD entries are stock, modded, or mixed."""
    configs_found = set()
    for b in blocks:
        if b.is_memg and b.spd_entries:
            for e in b.spd_entries:
                matched = False
                for gb, cfg in MEMORY_CONFIGS.items():
                    if cfg['byte6'] == e.byte6 and cfg['byte12'] == e.byte12:
                        configs_found.add(gb)
                        matched = True
                        break
                if not matched:
                    configs_found.add('custom')
            break  # Only check first MEMG block
    if not configs_found:
        return "No MEMG"
    if configs_found == {16}:
        return "Stock"
    if len(configs_found) == 1:
        gb = configs_found.pop()
        return f"Modded ({gb}GB)" if isinstance(gb, int) else "Custom"
    return "Mixed"

def density_from_bytes(byte6: int, byte12: int) -> str:
    """Map current byte6/byte12 to a total capacity string."""
    for gb, cfg in MEMORY_CONFIGS.items():
        if cfg['byte6'] == byte6 and cfg['byte12'] == byte12:
            return f"{gb}GB"
    return "16GB"

def _capacity_label(byte6: int, byte12: int, chip_count) -> str:
    """Return per-package capacity string like '4x 8GB' or '2x 16GB'.

    When chip_count is a tuple (ambiguous, e.g. Steam Deck LCD vs OLED),
    returns just the total (e.g. '16GB').
    """
    total_gb = None
    for gb, cfg in MEMORY_CONFIGS.items():
        if cfg['byte6'] == byte6 and cfg['byte12'] == byte12:
            total_gb = gb
            break
    if total_gb is None:
        return "Unknown"
    if isinstance(chip_count, tuple):
        return f"{total_gb}GB"
    return f"{chip_count}x {total_gb // chip_count}GB"

def _resolve_chip_count(device_profile: Optional[dict], variant: str = 'unknown'):
    """Resolve chip_count, using variant to disambiguate Steam Deck LCD/OLED."""
    chip_count = device_profile.get('chip_count') if device_profile else None
    if isinstance(chip_count, tuple) and variant in VARIANT_CHIP_COUNTS:
        return VARIANT_CHIP_COUNTS.get(variant, chip_count)
    return chip_count

def modify_bios_data(data: bytearray, entry_modifications: List[Dict], modify_magic: bool = False,
                     restore: bool = False) -> List[tuple]:
    """Modify BIOS data with per-entry configurations.

    Args:
        data: bytearray of BIOS
        entry_modifications: list of dicts with keys:
            'index': int - SPD entry index
            'target_gb': int|None - 16, 32, or 64 (None if custom bytes)
            'new_name': str|None - new module name or None to keep current
            'custom_byte6': int|None - custom byte6 value (when target_gb is None)
            'custom_byte12': int|None - custom byte12 value (when target_gb is None)
            'timing': dict|None - optional timing byte overrides with keys:
                'tCK', 'tAA', 'tRCD', 'tRPab', 'tRPpb' (int values)
        modify_magic: bool - modify APCB magic byte
    Returns:
        list of (offset, old_byte, new_byte) tuples
    """
    blocks = find_apcb_blocks(bytes(data))
    mods = []
    # Build a lookup: index -> modification
    mod_by_idx = {m['index']: m for m in entry_modifications}
    # Determine magic byte from first modification's target (or default 32)
    first_target = entry_modifications[0].get('target_gb') or 32 if entry_modifications else 32
    if restore: first_target = 16   # Restores the stock marker
    for block in [b for b in blocks if b.is_memg]:
        if not block.spd_entries: continue
        for idx, mod in mod_by_idx.items():
            if idx >= len(block.spd_entries): continue
            e = block.spd_entries[idx]
            # Use custom bytes if provided, else lookup from MEMORY_CONFIGS
            if mod.get('custom_byte6') is not None:
                new_b6, new_b12 = mod['custom_byte6'], mod['custom_byte12']
            else:
                config = MEMORY_CONFIGS[mod['target_gb']]
                new_b6, new_b12 = config['byte6'], config['byte12']
            # Write SPD config bytes (package type + module organization)
            b6, b12 = e.offset_in_file + SPD_BYTE_PKG_TYPE, e.offset_in_file + SPD_BYTE_MODULE_ORG
            mods.append((b6, data[b6], new_b6)); mods.append((b12, data[b12], new_b12))
            data[b6] = new_b6; data[b12] = new_b12
            # Write module name if changed
            new_name = mod.get('new_name')
            if new_name is not None and e.module_name_offset >= 0 and e.module_name_field_len > 0:
                name_bytes = new_name.encode('ascii', errors='replace')[:e.module_name_field_len]
                name_bytes = name_bytes + b'\x00' * (e.module_name_field_len - len(name_bytes))
                for i, nb in enumerate(name_bytes):
                    off = e.module_name_offset + i
                    if data[off] != nb:
                        mods.append((off, data[off], nb)); data[off] = nb
            # Write timing bytes if modified
            timing = mod.get('timing')
            if timing:
                for spd_off, key in [
                    (SPD_BYTE_TCKMIN, 'tCK'), (SPD_BYTE_TAAMIN, 'tAA'),
                    (SPD_BYTE_TRCDMIN, 'tRCD'), (SPD_BYTE_TRPABMIN, 'tRPab'),
                    (SPD_BYTE_TRPPBMIN, 'tRPpb')
                ]:
                    off = e.offset_in_file + spd_off
                    new_val = timing[key]
                    if data[off] != new_val:
                        mods.append((off, data[off], new_val))
                        data[off] = new_val
        if modify_magic:
            nb = 0x51 if first_target == 32 else 0x41
            if data[block.offset] != nb: mods.append((block.offset, data[block.offset], nb)); data[block.offset] = nb
        bb = data[block.offset:block.offset+block.data_size]
        nc = calculate_apcb_checksum(bytes(bb)); oc = data[block.offset+APCB_CHECKSUM_OFFSET]
        if oc != nc: data[block.offset+APCB_CHECKSUM_OFFSET] = nc; mods.append((block.offset+APCB_CHECKSUM_OFFSET, oc, nc))
        if not verify_apcb_checksum(bytes(data[block.offset:block.offset+block.data_size])):
            raise RuntimeError(f"Checksum failed at 0x{block.offset:08X}")
    return mods

# ── Screen Replacement Patch ──

def _find_bios_image(data) -> int:
    """Return the offset of the 16 MB BIOS image in a raw dump or .fd package."""
    if data[:2] != b'MZ':
        return 0
    pos = data.find(b'$_IFLASH_BIOSIMG')
    while pos >= 0:
        if pos + 24 <= len(data):
            size = struct.unpack_from('<I', data, pos + 20)[0]
            if size == 0x1000000 and pos + 24 + size <= len(data):
                return pos + 24
        pos = data.find(b'$_IFLASH_BIOSIMG', pos + 1)
    raise ValueError("No BIOS image found in this .fd file")


def _ec_sha256(ec) -> str:
    return hashlib.sha256(bytes(ec[EC_CODE[0]:EC_CHECKSUM + 2])).hexdigest()


def patch_screen(data: bytearray, screen_key: str) -> List[Tuple[int, str]]:
    """Patch Steam Deck LCD firmware for a replacement screen.

    Changes the EC firmware (EDID, link settings, panel startup, checksum) and
    adds the screen's tag to the version strings. Both EC copies must be Valve's
    stock firmware. An F7A0133 result must also match the vendor's firmware.

    `data` is only changed if everything succeeds. Returns (offset, description)
    tuples, or an empty list if this screen's patch is already there. Raises
    ValueError if the firmware is not supported.
    """
    profile = SCREEN_PROFILES[screen_key]
    name = profile['name']
    base = _find_bios_image(data)
    if len(data) < base + EC_COPIES[-1] + EC_CHECKSUM + 2:
        raise ValueError("The file is too small to hold a Steam Deck BIOS image")

    starts = [base + copy for copy in EC_COPIES]
    current = tuple(_ec_sha256(data[s:s + 0x20000]) for s in starts)
    if current == profile['ec_sha256']:
        return []
    if len(set(current)) != 1 or current[0] not in EC_STOCK:
        raise ValueError(
            "Screen patches need a stock Steam Deck LCD BIOS, F7A0108 to F7A0133.\n"
            "The embedded controller firmware in this file is a different version,\n"
            "or it was already modified. Start from an unmodified file.")
    version, *code_offsets = EC_STOCK[current[0]]

    out = bytearray(data)
    patches = []
    for index, start in enumerate(starts):
        changes = list(profile['ec_patches'].items())
        changes += [(offset, value) for offset, value
                    in zip(code_offsets, profile['ec_code']) if value]
        for offset, value in changes:
            value = bytes.fromhex(value)
            out[start + offset:start + offset + len(value)] = value
        fmt = '>BI' if index == 0 else '<BI'
        records = b''.join(struct.pack(fmt, reg, value)
                           for reg, value in profile['ec_panel_init'])
        out[start + EC_PANEL_INIT:start + EC_PANEL_INIT + len(records)] = records
        checksum = sum(out[start + EC_CODE[0]:start + EC_CODE[1]]) & 0xFFFF
        struct.pack_into('>H', out, start + EC_CHECKSUM, checksum)
        if (version == 'F7A0133' and
                _ec_sha256(out[start:start + 0x20000]) != profile['ec_sha256'][index]):
            raise ValueError("Internal error: the patched controller firmware does "
                             "not match the vendor's. Nothing was changed.")
        patches.append((start, f"Controller firmware copy {index + 1} set up for {name}, "
                               f"checksum 0x{checksum:04X}"))

    # Version strings: use only the empty space right after the version
    tag = b' ' + profile['version_tag'].encode('ascii')
    prefix = BVDT_MAGIC + b'\x00\x00\x00$\x00\x00\x00$' + version.encode('ascii')
    pos = out.find(prefix + b'\x00')
    while pos >= 0:
        end = pos + len(prefix)
        if any(out[end:end + len(tag) + 1]):
            raise ValueError("Unexpected data after the BIOS version string")
        out[end:end + len(tag)] = tag
        patches.append((end, f"Version string: '{version}' -> '{version}{tag.decode()}'"))
        pos = out.find(prefix + b'\x00', end)

    data[:] = out
    return patches


# --- Boot Logo ---
#
# The logo is a PNG file inside the LZMA-compressed UEFI volume. Limits come from
# firmware known to work: Valve's logos are 8-bit RGB and RGBA at 1280x720, and
# DeckSight's is 8-bit RGBA at its full panel size, 1920x1080, in 71,735 bytes.

LOGO_FILE_GUID = bytes.fromhex('3C32DAF0A443DB48AEFECB314F7F5F6E')
LZMA_VOLUME_FILE_GUID = bytes.fromhex('C98ABC20D1940842AB285D673FD73486')
LZMA_SECTION_GUID = bytes.fromhex('98584EEE143959429D6EDC7BD79403CF')
LOGO_MAX_BYTES = 71735
LOGO_MAX_SIZE = {None: (1280, 800), 'deckhd': (1920, 1200), 'decksight': (1920, 1080)}
PNG_MAGIC = b'\x89PNG\r\n\x1a\n'


def _png_chunk(kind: bytes, body: bytes) -> bytes:
    return (struct.pack('>I', len(body)) + kind + body
            + struct.pack('>I', zlib.crc32(kind + body)))


def load_logo(path: str, screen_key: Optional[str] = None) -> bytes:
    """Read and check a PNG boot logo. Returns it with only the image chunks.

    Raises ValueError with a message for the user if it cannot be used.
    """
    with open(path, 'rb') as f:
        png = f.read()
    if png[:8] != PNG_MAGIC:
        raise ValueError("The boot logo must be a PNG file")

    chunks = []
    pos = 8
    while pos + 12 <= len(png):
        length = struct.unpack_from('>I', png, pos)[0]
        kind = png[pos + 4:pos + 8]
        body = png[pos + 8:pos + 8 + length]
        if (pos + 12 + length > len(png)
                or struct.unpack_from('>I', png, pos + 8 + length)[0] != zlib.crc32(kind + body)):
            raise ValueError("The boot logo PNG is damaged")
        chunks.append((kind, body))
        pos += 12 + length
        if kind == b'IEND':
            break
    if (not chunks or chunks[0][0] != b'IHDR' or len(chunks[0][1]) != 13
            or chunks[-1][0] != b'IEND'):
        raise ValueError("The boot logo PNG is damaged")

    width, height, depth, color, _, _, interlace = struct.unpack('>IIBBBBB', chunks[0][1])
    if depth != 8 or color not in (2, 6) or interlace:
        raise ValueError("The boot logo must be a 24-bit or 32-bit color PNG, not interlaced")
    max_width, max_height = LOGO_MAX_SIZE[screen_key]
    if not (0 < width <= max_width and 0 < height <= max_height):
        raise ValueError(f"The boot logo is {width}x{height}. The largest size for this "
                         f"screen is {max_width}x{max_height}")

    row = 1 + width * (3 if color == 2 else 4)
    try:
        decoder = zlib.decompressobj()
        pixels = decoder.decompress(b''.join(b for k, b in chunks if k == b'IDAT'),
                                    row * height + 1)
    except zlib.error:
        raise ValueError("The boot logo PNG is damaged")
    if len(pixels) != row * height or not decoder.eof or max(pixels[::row]) > 4:
        raise ValueError("The boot logo PNG is damaged")

    # Recompress as well as possible, and leave out text and color profile chunks
    result = (PNG_MAGIC + _png_chunk(b'IHDR', chunks[0][1])
              + _png_chunk(b'IDAT', zlib.compress(pixels, 9)) + _png_chunk(b'IEND', b''))
    if len(result) > LOGO_MAX_BYTES:
        raise ValueError(f"The boot logo is {len(result):,} bytes. The limit is "
                         f"{LOGO_MAX_BYTES:,}. Use a simpler image, with fewer colors "
                         "or more plain background")
    return result


def _pad_png(png: bytes, size: int) -> bytes:
    """Grow a PNG to an exact size with a text chunk, which decoders skip."""
    extra = size - len(png)
    if extra == 0:
        return png
    body = b'Comment\x00' + b' ' * (extra - 20)
    return png[:33] + _png_chunk(b'tEXt', body) + png[33:]


def _u24(data, offset: int) -> int:
    return int.from_bytes(data[offset:offset + 3], 'little')


def _ffs_files(data, volume: int):
    """Yield (offset, size) for each file in a UEFI firmware volume."""
    length = struct.unpack_from('<Q', data, volume + 32)[0]
    header, ext = struct.unpack_from('<H2xH', data, volume + 48)
    pos = volume + header
    if ext:
        pos = volume + ext + struct.unpack_from('<I', data, volume + ext + 16)[0]
    while True:
        pos = volume + ((pos - volume + 7) & ~7)
        if pos + 24 > volume + length or data[pos:pos + 24] == b'\xff' * 24:
            return
        size = _u24(data, pos + 20)
        if data[pos + 19] & 1:
            size = struct.unpack_from('<Q', data, pos + 24)[0]
        if size < 24 or pos + size > volume + length:
            raise ValueError("The UEFI volume in this BIOS is damaged")
        yield pos, size
        pos += size


def _fix_ffs_header(data: bytearray, pos: int, size: int):
    """Set a file's size and header checksum."""
    data[pos + 20:pos + 23] = size.to_bytes(3, 'little')
    data[pos + 16] = 0
    data[pos + 16] = -(sum(data[pos:pos + 23]) - data[pos + 17]) & 0xFF


def _lzma_unpack(stream: bytes) -> bytes:
    """Decompress an LZMA stream that may be followed by padding."""
    decoder = lzma.LZMADecompressor(lzma.FORMAT_ALONE)
    try:
        raw = decoder.decompress(stream)
    except lzma.LZMAError:
        raise ValueError("The compressed volume in this BIOS is damaged")
    if not decoder.eof:
        raise ValueError("The compressed volume in this BIOS is damaged")
    return raw


def _lzma_end_state(stream: bytes, raw: bytes) -> Tuple[int, int]:
    """Follow an LZMA stream (lc=3, lp=0, pb=2) to the end of the known data.

    Returns the number of bytes read and the range decoder's code value there.
    """
    size = len(raw)
    stream += b'\x00' * 8
    code = int.from_bytes(stream[1:5], 'big')
    rng = 0xFFFFFFFF
    pos = 5

    def bit(probs, index):
        nonlocal rng, code, pos
        prob = probs[index]
        bound = (rng >> 11) * prob
        if code < bound:
            rng = bound
            probs[index] = prob + ((2048 - prob) >> 5)
            result = 0
        else:
            rng -= bound
            code -= bound
            probs[index] = prob - (prob >> 5)
            result = 1
        if rng < 0x1000000:
            rng <<= 8
            code = code << 8 | stream[pos]
            pos += 1
        return result

    def tree(probs, base, bits):
        index = 1
        for _ in range(bits):
            index = index << 1 | bit(probs, base + index)
        return index - (1 << bits)

    def reverse_tree(probs, base, bits):
        index = 1
        value = 0
        for shift in range(bits):
            b = bit(probs, base + index)
            index = index << 1 | b
            value |= b << shift
        return value

    def match_length(coder, pos_state):
        choice, low, mid, high = coder
        if not bit(choice, 0):
            return 2 + tree(low, pos_state << 3, 3)
        if not bit(choice, 1):
            return 10 + tree(mid, pos_state << 3, 3)
        return 18 + tree(high, 0, 8)

    literal = [1024] * (0x300 * 8)
    is_match, is_rep0_long = [1024] * 192, [1024] * 192
    is_rep, is_rep0, is_rep1, is_rep2 = ([1024] * 12 for _ in range(4))
    slots, special, align = [1024] * 256, [1024] * 128, [1024] * 16
    match_coder, rep_coder = (([1024] * 2, [1024] * 32, [1024] * 32, [1024] * 256)
                              for _ in range(2))
    state = rep0 = rep1 = rep2 = rep3 = done = 0

    while done < size:
        pos_state = done & 3
        if not bit(is_match, state << 4 | pos_state):
            base = 0x300 * (raw[done - 1] >> 5 if done else 0)
            symbol = 0x100 | raw[done]
            index = 1
            matched = raw[done - rep0 - 1] if state >= 7 else -1
            for shift in range(7, -1, -1):
                offset = base + index
                if matched >= 0:
                    match_bit = matched >> shift & 1
                    offset += 0x100 + (match_bit << 8)
                b = bit(literal, offset)
                index = index << 1 | b
                if matched >= 0 and b != match_bit:
                    matched = -1
            if index != symbol:
                raise ValueError("Internal error: could not compress the UEFI volume")
            done += 1
            state = 0 if state < 4 else state - 3 if state < 10 else state - 6
            continue
        if bit(is_rep, state):
            if not bit(is_rep0, state):
                if not bit(is_rep0_long, state << 4 | pos_state):
                    state = 9 if state < 7 else 11
                    done += 1
                    continue
            elif not bit(is_rep1, state):
                rep0, rep1 = rep1, rep0
            elif not bit(is_rep2, state):
                rep0, rep1, rep2 = rep2, rep0, rep1
            else:
                rep0, rep1, rep2, rep3 = rep3, rep0, rep1, rep2
            length = match_length(rep_coder, pos_state)
            state = 8 if state < 7 else 11
        else:
            rep1, rep2, rep3 = rep0, rep1, rep2
            length = match_length(match_coder, pos_state)
            state = 7 if state < 7 else 10
            slot = tree(slots, min(length - 2, 3) << 6, 6)
            if slot < 4:
                rep0 = slot
            else:
                bits = (slot >> 1) - 1
                rep0 = (2 | slot & 1) << bits
                if slot < 14:
                    rep0 += reverse_tree(special, rep0 - slot, bits)
                else:
                    direct = 0
                    for _ in range(bits - 4):
                        rng >>= 1
                        b = 0
                        if code >= rng:
                            code -= rng
                            b = 1
                        direct = direct << 1 | b
                        if rng < 0x1000000:
                            rng <<= 8
                            code = code << 8 | stream[pos]
                            pos += 1
                    rep0 += (direct << 4) + reverse_tree(align, 0, 4)
        done += length
    if done != size:
        raise ValueError("Internal error: could not compress the UEFI volume")
    return pos, code


def _lzma_pack(raw: bytes) -> bytes:
    """Compress like the vendor's firmware: known size and no end marker.

    Python's encoder always writes an end marker. Without one, the stream has to
    end with the decoder's code value at zero, so subtract what is left of it.
    """
    filters = [{'id': lzma.FILTER_LZMA1, 'preset': 9, 'dict_size': 0x800000,
                'lc': 3, 'lp': 0, 'pb': 2}]
    packed = lzma.compress(raw, lzma.FORMAT_ALONE, filters=filters)
    body = packed[13:]
    used, code = _lzma_end_state(body, raw)
    body = (int.from_bytes(body[:used], 'big') - code).to_bytes(used, 'big')
    result = packed[:5] + struct.pack('<Q', len(raw)) + body
    if _lzma_unpack(result) != raw:
        raise ValueError("Internal error: could not compress the UEFI volume")
    return result


def _replace_logo_in_volume(raw: bytes, png: bytes) -> bytes:
    """Replace the logo in the decompressed data. Returns the same object if equal."""
    # Data starts with a raw section, then a volume image section (extended size)
    first = (_u24(raw, 0) + 3) & ~3
    if raw[3] != 0x19 or raw[first:first + 4] != b'\xff\xff\xff\x17':
        raise ValueError("The UEFI volume in this BIOS has an unknown layout")
    volume = first + 8
    matches = [(pos, size) for pos, size in _ffs_files(raw, volume)
               if raw[pos:pos + 16] == LOGO_FILE_GUID]
    if len(matches) != 1:
        raise ValueError("The boot logo was not found in this BIOS")
    pos, size = matches[0]
    if (_u24(raw, pos + 24) != size - 24 or raw[pos + 27] != 0x19
            or raw[pos + 28:pos + 36] != PNG_MAGIC):
        raise ValueError("The boot logo in this BIOS has an unknown format")

    # Growing by whole 4 KB pages keeps the alignment of every file after the logo.
    # The PNG padding chunk needs at least 20 bytes.
    room = size - 28
    grow = 0
    while room + grow != len(png) and room + grow < len(png) + 20:
        grow += 0x1000
    new_size = size + grow
    logo = bytearray(raw[pos:pos + 24]) + (new_size - 24).to_bytes(3, 'little') + b'\x19'
    logo += _pad_png(png, room + grow)
    _fix_ffs_header(logo, 0, new_size)
    if raw[pos:pos + size] == logo:
        return raw
    out = bytearray(raw[:pos] + logo + raw[pos + size:])
    if grow:
        length, = struct.unpack_from('<Q', raw, volume + 32)
        header, = struct.unpack_from('<H', raw, volume + 48)
        blocks, block_size = struct.unpack_from('<II', raw, volume + 56)
        if blocks * block_size != length or block_size != 0x1000:
            raise ValueError("The UEFI volume in this BIOS has an unknown layout")
        struct.pack_into('<I', out, first + 4, struct.unpack_from('<I', raw, first + 4)[0] + grow)
        struct.pack_into('<Q', out, volume + 32, length + grow)
        struct.pack_into('<I', out, volume + 56, blocks + grow // block_size)
        struct.pack_into('<H', out, volume + 50, 0)
        total = sum(struct.unpack_from(f'<{header // 2}H', out, volume))
        struct.pack_into('<H', out, volume + 50, -total & 0xFFFF)

    # Every other file must be unchanged
    before = [raw[p:p + s] for p, s in _ffs_files(raw, volume) if p != pos]
    after = [out[p:p + s] for p, s in _ffs_files(out, volume) if p != pos]
    if before != after:
        raise ValueError("Internal error: the logo change affected other files")
    return bytes(out)


def _edit_uefi_volumes(data: bytearray, edit, description: str) -> List[Tuple[int, str]]:
    """Apply edit(raw) to every compressed UEFI volume in Steam Deck firmware.

    `data` is only changed if everything succeeds. Returns (offset, description)
    tuples, or an empty list if there was nothing to change. Raises ValueError if
    the firmware is not supported.
    """
    base = _find_bios_image(data)
    out = bytearray(data)
    patches = []
    done = {}
    found = 0
    pos = data.find(LZMA_VOLUME_FILE_GUID, base)
    while pos >= 0:
        volume = pos - 0x78
        section = pos + 24
        if (volume >= base and data[volume + 40:volume + 44] == b'_FVH'
                and data[section + 3] == 0x02
                and data[section + 4:section + 20] == LZMA_SECTION_GUID):
            found += 1
            size = _u24(data, pos + 20)
            section_size = _u24(data, section)
            start = section + struct.unpack_from('<H', data, section + 20)[0]
            end = volume + struct.unpack_from('<Q', data, volume + 32)[0]
            if section_size != size - 24 or any(b != 0xFF for b in data[pos + size:end]):
                raise ValueError("The UEFI volume in this BIOS has an unknown layout")
            stream = bytes(data[start:pos + size])
            if stream not in done:
                raw = _lzma_unpack(stream)
                new = edit(raw)
                done[stream] = None if new is raw else _lzma_pack(new)
            packed = done[stream]
            if packed is not None:
                new_size = start - pos + len(packed)
                if pos + new_size > end or new_size > 0xFFFFFF:
                    raise ValueError("There is not enough room for this change")
                out[start:end] = packed + b'\xff' * (end - start - len(packed))
                out[section:section + 3] = (new_size - 24).to_bytes(3, 'little')
                _fix_ffs_header(out, pos, new_size)
                patches.append((pos, description))
        pos = data.find(LZMA_VOLUME_FILE_GUID, pos + 1)
    if not found:
        raise ValueError("No Steam Deck UEFI volume was found in this BIOS")
    data[:] = out
    return patches


def patch_logo(data: bytearray, png: bytes) -> List[Tuple[int, str]]:
    """Replace the boot logo in Steam Deck firmware with a PNG from load_logo().

    See _edit_uefi_volumes() for the return value and errors.
    """
    return _edit_uefi_volumes(data, lambda raw: _replace_logo_in_volume(raw, png),
                              f"Boot logo replaced ({len(png):,} bytes)")


# --- Power Limit ---

POWER_LIMIT_STOCK = 15000       # mW, Valve's maximum and default
POWER_LIMIT_MAX = 50000         # mW
# The Fast and Slow PPT Limit questions in the setup menu: minimum 10,000 mW, then
# the maximum, a step of 0, and the default value.
POWER_LIMIT_QUESTION = re.compile(
    rb'\x10\x12\x10\x27\x00\x00(?:\x98\x3a|\x50\xc3)\x00\x00\x00\x00\x00\x00'
    rb'\x5b\x09\x00\x00\x02(?:\x98\x3a|\x50\xc3)\x00\x00')
POWER_LIMIT_HELP = '10000mW ~ {}mW'


def _raise_power_limit_in_volume(raw: bytes) -> bytes:
    """Set the PPT limits to maximum 50 W, default 15 W. Returns the same object if equal."""
    matches = [match.start() for match in POWER_LIMIT_QUESTION.finditer(raw)]
    if len(matches) != 2:
        raise ValueError("The power limit settings were not found in this BIOS")
    volume = ((_u24(raw, 0) + 3) & ~3) + 8
    owner = [(pos, size) for pos, size in _ffs_files(raw, volume)
             if pos < matches[0] and matches[1] < pos + size]
    # A file with its own data checksum would need that updated too
    if len(owner) != 1 or raw[owner[0][0] + 19] & 0x40:
        raise ValueError("The power limit settings in this BIOS have an unknown layout")

    out = bytearray(raw)
    for match in matches:
        struct.pack_into('<I', out, match + 6, POWER_LIMIT_MAX)
        struct.pack_into('<I', out, match + 19, POWER_LIMIT_STOCK)
    pos, size = owner[0]
    old, new = (POWER_LIMIT_HELP.format(limit).encode('utf-16-le')
                for limit in (POWER_LIMIT_STOCK, POWER_LIMIT_MAX))
    out[pos:pos + size] = out[pos:pos + size].replace(old, new)
    return raw if out == raw else bytes(out)


def patch_power_limit(data: bytearray) -> List[Tuple[int, str]]:
    """Let the Fast and Slow PPT limits go up to 50 W. The default stays 15 W.

    Also corrects BIOS files where the default was raised to 50 W.
    See _edit_uefi_volumes() for the return value and errors.
    """
    return _edit_uefi_volumes(data, _raise_power_limit_in_volume,
                              "Power limit: maximum 50 W, default 15 W")

# ── PE Authenticode Signing (restored in v2.0.0 — CVE-2025-4275 SecureFlash injection) ──

def _check_signing_available():
    """Check if the cryptography library is available for signing."""
    try:
        from cryptography.hazmat.primitives import hashes, serialization
        from cryptography.hazmat.primitives.asymmetric import rsa, padding
        from cryptography.x509 import CertificateBuilder, Name, NameAttribute, NameOID
        from cryptography import x509
        return True
    except ImportError:
        return False


# --- DER Encoding Helpers ---

def _der_length(length):
    """Encode a DER length field."""
    if length < 0x80:
        return bytes([length])
    elif length < 0x100:
        return bytes([0x81, length])
    elif length < 0x10000:
        return bytes([0x82, (length >> 8) & 0xFF, length & 0xFF])
    elif length < 0x1000000:
        return bytes([0x83, (length >> 16) & 0xFF, (length >> 8) & 0xFF, length & 0xFF])
    else:
        return bytes([0x84, (length >> 24) & 0xFF, (length >> 16) & 0xFF,
                      (length >> 8) & 0xFF, length & 0xFF])

def _der_tag(tag, content):
    return bytes([tag]) + _der_length(len(content)) + content

def _der_sequence(content):
    return _der_tag(0x30, content)

def _der_set(content):
    return _der_tag(0x31, content)

def _der_oid(oid_str):
    """Encode a dotted OID string to DER."""
    parts = [int(x) for x in oid_str.split('.')]
    encoded = bytes([40 * parts[0] + parts[1]])
    for val in parts[2:]:
        if val < 0x80:
            encoded += bytes([val])
        elif val < 0x4000:
            encoded += bytes([(val >> 7) | 0x80, val & 0x7F])
        elif val < 0x200000:
            encoded += bytes([(val >> 14) | 0x80, ((val >> 7) & 0x7F) | 0x80, val & 0x7F])
        else:
            encoded += bytes([(val >> 21) | 0x80, ((val >> 14) & 0x7F) | 0x80,
                            ((val >> 7) & 0x7F) | 0x80, val & 0x7F])
    return _der_tag(0x06, encoded)

def _der_integer(value):
    if isinstance(value, int):
        if value == 0:
            return _der_tag(0x02, b'\x00')
        result = []
        v = value
        while v > 0:
            result.insert(0, v & 0xFF)
            v >>= 8
        if result[0] & 0x80:
            result.insert(0, 0)
        return _der_tag(0x02, bytes(result))
    return _der_tag(0x02, value)

def _der_octet_string(data):
    return _der_tag(0x04, data)

def _der_null():
    return bytes([0x05, 0x00])

def _der_context(tag_num, content, constructed=True):
    tag = (0xA0 if constructed else 0x80) | tag_num
    return _der_tag(tag, content)

def _der_utctime(dt):
    return _der_tag(0x17, dt.strftime('%y%m%d%H%M%SZ').encode('ascii'))


# --- Authenticode OIDs ---

_OID_PKCS7_SIGNED_DATA = '1.2.840.113549.1.7.2'
_OID_SPC_INDIRECT_DATA = '1.3.6.1.4.1.311.2.1.4'
_OID_SPC_PE_IMAGE_DATA = '1.3.6.1.4.1.311.2.1.15'
_OID_SPC_SP_OPUS_INFO  = '1.3.6.1.4.1.311.2.1.12'
_OID_SHA256            = '2.16.840.1.101.3.4.2.1'
_OID_RSA_ENCRYPTION    = '1.2.840.113549.1.1.1'
_OID_CONTENT_TYPE      = '1.2.840.113549.1.9.3'
_OID_MESSAGE_DIGEST    = '1.2.840.113549.1.9.4'


# --- EFI_SIGNATURE_LIST Builder (for NVRAM injection) ---

# EFI_CERT_X509_GUID = {a5c059a1-94e4-4aa7-87b5-ab155c2bf072}
_EFI_CERT_X509_GUID = bytes([
    0xa1, 0x59, 0xc0, 0xa5, 0xe4, 0x94, 0xa7, 0x4a,
    0x87, 0xb5, 0xab, 0x15, 0x5c, 0x2b, 0xf0, 0x72
])
_SD_APCB_OWNER_GUID = bytes([
    0x50, 0x41, 0x44, 0x53, 0x42, 0x43, 0x4f, 0x54,
    0x4f, 0x4c, 0x00, 0x00, 0x00, 0x00, 0x00, 0x01
])

def build_esl(cert_der: bytes) -> bytes:
    """Build an EFI_SIGNATURE_LIST blob for NVRAM injection.

    Wraps a DER-encoded X.509 certificate in EFI_SIGNATURE_LIST format
    with efivarfs attribute prefix, ready to write to:
      /sys/firmware/efi/efivars/SecureFlashCertData-382af2bb-ffff-abcd-aaee-cce099338877
    """
    sig_size = 16 + len(cert_der)
    list_size = 28 + sig_size
    esl = bytearray()
    esl.extend(_EFI_CERT_X509_GUID)
    esl.extend(struct.pack('<I', list_size))
    esl.extend(struct.pack('<I', 0))            # SignatureHeaderSize
    esl.extend(struct.pack('<I', sig_size))
    esl.extend(_SD_APCB_OWNER_GUID)
    esl.extend(cert_der)
    # Prepend efivarfs attributes (NV|BS|RT = 0x07)
    return struct.pack('<I', 0x00000007) + bytes(esl)


def _read_cert_der(cert_path: str) -> bytes:
    """Read an X.509 certificate as DER from a .der file or an .esl made by build_esl()."""
    with open(cert_path, 'rb') as f:
        blob = f.read()
    if cert_path.lower().endswith('.esl'):
        # 4 attribute bytes + 28 byte list header + 16 byte owner GUID, then the cert
        if blob[4:20] != _EFI_CERT_X509_GUID or len(blob) <= 48:
            raise ValueError(f"Not an X.509 signature list: {cert_path}")
        blob = blob[48:]
    return blob


def _find_signing_cert(key_path: str, *dirs: str) -> Optional[str]:
    """Find the saved certificate that belongs to a signing key.

    The firmware, NVRAM and isflash.bin must all use the same certificate, so a
    reused key has to keep its certificate. Files for a different key are skipped.
    """
    from cryptography import x509 as _x509
    from cryptography.hazmat.primitives.serialization import load_pem_private_key
    with open(key_path, 'rb') as f:
        public = load_pem_private_key(f.read(), password=None).public_key().public_numbers()
    base = os.path.splitext(key_path)[0]
    candidates = [base + ext for ext in ('.der', '_cert.der', '.cert.der')]
    for d in (os.path.dirname(key_path) or '.',) + dirs:
        candidates += [os.path.join(d, 'signing_cert.der'), os.path.join(d, 'signing_cert.esl')]
    for path in candidates:
        if not os.path.isfile(path):
            continue
        try:
            cert = _x509.load_der_x509_certificate(_read_cert_der(path))
            if cert.public_key().public_numbers() == public:
                return path
        except (ValueError, AttributeError):
            continue
    return None


def _save_signing_files(out_dir: str, cert_der: bytes, new_key_pem: Optional[bytes] = None) -> None:
    """Write the certificate (.der and .esl), and the key if it is new, to out_dir."""
    files = {'signing_cert.der': cert_der, 'signing_cert.esl': build_esl(cert_der)}
    if new_key_pem is not None:
        files['signing_key.pem'] = new_key_pem
    for name, content in files.items():
        with open(os.path.join(out_dir, name), 'wb') as f:
            f.write(content)


def _compute_pe_checksum(data):
    """Compute PE checksum (same algorithm as Windows MapFileAndCheckSum)."""
    pe_offset = struct.unpack_from('<I', data, 0x3C)[0]
    checksum_offset = pe_offset + 4 + 20 + 64

    checksum = 0
    remainder = len(data) % 4
    for i in range(0, len(data) - remainder, 4):
        if i == checksum_offset:
            continue
        val = struct.unpack_from('<I', data, i)[0]
        checksum = (checksum & 0xFFFFFFFF) + val + (checksum >> 32)
        checksum = (checksum & 0xFFFF) + (checksum >> 16)

    if remainder:
        val = int.from_bytes(data[-(remainder):] + b'\x00' * (4 - remainder), 'little')
        checksum = (checksum & 0xFFFFFFFF) + val + (checksum >> 32)
        checksum = (checksum & 0xFFFF) + (checksum >> 16)

    checksum = (checksum & 0xFFFF) + (checksum >> 16)
    return (checksum + len(data)) & 0xFFFFFFFF


def _compute_authenticode_hash(data):
    """Compute the Authenticode PE hash per Microsoft's specification."""
    pe_offset = struct.unpack_from('<I', data, 0x3C)[0]
    coff_start = pe_offset + 4
    num_sections = struct.unpack_from('<H', data, coff_start + 2)[0]
    opt_header_size = struct.unpack_from('<H', data, coff_start + 16)[0]

    opt_start = coff_start + 20
    magic = struct.unpack_from('<H', data, opt_start)[0]
    checksum_offset = opt_start + 64
    dd_start = opt_start + (112 if magic == 0x20B else 96)
    secdir_offset = dd_start + 32

    size_of_headers = struct.unpack_from('<I', data, opt_start + 60)[0]
    section_table_offset = opt_start + opt_header_size

    h = hashlib.sha256()
    h.update(data[:checksum_offset])
    h.update(data[checksum_offset + 4:secdir_offset])
    h.update(data[secdir_offset + 8:size_of_headers])

    sections = []
    for i in range(num_sections):
        sec_off = section_table_offset + i * 40
        raw_size = struct.unpack_from('<I', data, sec_off + 16)[0]
        raw_ptr = struct.unpack_from('<I', data, sec_off + 20)[0]
        if raw_size > 0:
            sections.append((raw_ptr, raw_size))
    sections.sort(key=lambda s: s[0])

    sum_of_bytes_hashed = size_of_headers
    for ptr, size in sections:
        h.update(data[ptr:ptr + size])
        end = ptr + size
        if end > sum_of_bytes_hashed:
            sum_of_bytes_hashed = end

    file_end = len(data)
    if sum_of_bytes_hashed < file_end:
        h.update(data[sum_of_bytes_hashed:file_end])

    return h.digest()


# --- Insyde IFLASH Records ---
#
# A Steam Deck .fd is a signed PE that contains a second signed PE:
#
#   outer PE
#     DRV_IMG record -> inner PE
#                         BIOSIMG record: the BIOS image
#                         INI_IMG record: flash settings
#                         BIOSCER record: RSA signature of the BIOS image
#                         BIOSCR2 record: empty
#                         Authenticode signature of the inner PE
#     Authenticode signature of the outer PE
#
# Record header (24 bytes): "$_IFLASH_" + 7-byte tag, u32 total size,
# u32 payload size. Records start on 32-byte boundaries of their PE.

_IFLASH_PREFIX = b'$_IFLASH_'
_IFLASH_HEADER_SIZE = 24
_IFLASH_ALIGN = 32


def _find_iflash_record(pe_data, tag):
    """Return (header offset, payload size) of the only record with this tag."""
    found = []
    pos = pe_data.find(_IFLASH_PREFIX + tag)
    while pos >= 0:
        if pos % _IFLASH_ALIGN == 0 and pos + _IFLASH_HEADER_SIZE <= len(pe_data):
            found.append((pos, struct.unpack_from('<I', pe_data, pos + 20)[0]))
        pos = pe_data.find(_IFLASH_PREFIX + tag, pos + 1)
    if len(found) != 1:
        raise ValueError(f"Unexpected firmware layout: {len(found)} "
                         f"{tag.decode()} records, expected 1")
    return found[0]


def _pe_signing_offsets(pe_data):
    """Return (checksum offset, security directory offset) of a PE."""
    if pe_data[:2] != b'MZ':
        raise ValueError("Unexpected firmware layout: no PE where one was expected")
    pe = struct.unpack_from('<I', pe_data, 0x3C)[0]
    if pe_data[pe:pe + 4] != b'PE\x00\x00':
        raise ValueError("Unexpected firmware layout: invalid PE signature")
    opt = pe + 24
    magic = struct.unpack_from('<H', pe_data, opt)[0]
    return opt + 64, opt + (112 if magic == 0x20B else 96) + 32


def _attach_pe_signature(body, cert_der, key):
    """Sign a PE that has no signature table, append the table, fix the checksum."""
    data = bytearray(body)
    checksum_offset, secdir_offset = _pe_signing_offsets(data)
    struct.pack_into('<II', data, secdir_offset, 0, 0)
    struct.pack_into('<I', data, checksum_offset, 0)
    pkcs7 = _build_pkcs7(_compute_authenticode_hash(bytes(data)), cert_der, key)
    win_cert = _build_win_certificate(pkcs7)
    struct.pack_into('<II', data, secdir_offset, len(data), len(win_cert))
    data.extend(win_cert)
    struct.pack_into('<I', data, checksum_offset, _compute_pe_checksum(bytes(data)))
    return bytes(data)


def _set_last_section_end(data):
    """Make the last PE section, and SizeOfImage, end at the end of `data`."""
    pe = struct.unpack_from('<I', data, 0x3C)[0]
    opt = pe + 24
    count = struct.unpack_from('<H', data, pe + 6)[0]
    table = opt + struct.unpack_from('<H', data, pe + 20)[0]
    section_align, file_align = struct.unpack_from('<II', data, opt + 32)
    sec = max((table + 40 * i for i in range(count)),
              key=lambda o: sum(struct.unpack_from('<II', data, o + 16)))
    vaddr, _, raw_ptr = struct.unpack_from('<III', data, sec + 12)
    size = len(data) - raw_ptr
    if size <= 0 or len(data) % file_align:
        raise ValueError("Unexpected firmware layout: cannot resize the last PE section")
    struct.pack_into('<I', data, sec + 8, size)
    struct.pack_into('<I', data, sec + 16, size)
    image_end = vaddr + size
    struct.pack_into('<I', data, opt + 56, image_end + (-image_end % section_align))


def _resign_inner_layers(body, cert_der, key):
    """Re-sign the BIOS image and the inner PE of an outer PE without its signature.

    Returns `body` unchanged if it holds no IFLASH records.
    """
    if _IFLASH_PREFIX + b'DRV_IMG' not in body:
        if _IFLASH_PREFIX + b'BIOSCER' in body:
            raise ValueError("Unexpected firmware layout: BIOSCER record without DRV_IMG")
        return bytes(body)

    from cryptography.hazmat.primitives import hashes as _hashes
    from cryptography.hazmat.primitives.asymmetric import padding as _padding

    # The inner PE's own header says where its signature starts. The record's
    # payload size is not used, because versions up to 2.0.2 wrote a wrong one.
    drv, _ = _find_iflash_record(body, b'DRV_IMG')
    drv_start = drv + _IFLASH_HEADER_SIZE
    inner = bytearray(body[drv_start:])
    _, secdir_offset = _pe_signing_offsets(inner)
    inner_end = struct.unpack_from('<I', inner, secdir_offset)[0]
    if not 0 < inner_end <= len(inner) - 8:
        raise ValueError("Unexpected firmware layout: the inner PE is not signed")
    old_cert_size = struct.unpack_from('<I', inner, inner_end)[0]
    if any(inner[inner_end + old_cert_size:]):
        raise ValueError("Unexpected firmware layout: data after the inner PE")
    del inner[inner_end:]

    # BIOSCER: RSA signature of the BIOS image
    img, img_size = _find_iflash_record(inner, b'BIOSIMG')
    cer, cer_size = _find_iflash_record(inner, b'BIOSCER')
    img += _IFLASH_HEADER_SIZE
    cer += _IFLASH_HEADER_SIZE
    if not img_size or img + img_size > len(inner) or cer + cer_size > len(inner):
        raise ValueError("Unexpected firmware layout: a record runs past the inner PE")
    if key.key_size != cer_size * 8:
        raise ValueError(f"This firmware needs an RSA-{cer_size * 8} signing key, "
                         f"but the key is RSA-{key.key_size}")
    inner[cer:cer + cer_size] = key.sign(bytes(inner[img:img + img_size]),
                                         _padding.PKCS1v15(), _hashes.SHA256())

    # Inner PE, then the record and section that hold it
    signed_inner = _attach_pe_signature(inner, cert_der, key)
    total = _IFLASH_HEADER_SIZE + len(signed_inner)
    total += -total % _IFLASH_ALIGN
    data = bytearray(body[:drv_start]) + signed_inner
    data.extend(bytes(drv + total - len(data)))
    struct.pack_into('<II', data, drv + 16, total, len(signed_inner))
    _set_last_section_end(data)
    return bytes(data)


def _build_spc_indirect_data(pe_hash):
    """Build SPC_INDIRECT_DATA_CONTENT for Authenticode."""
    spc_flags = _der_tag(0x03, bytes([0x00]))
    spc_link = _der_context(0, b'', constructed=False)
    spc_file = _der_context(2, spc_link)
    spc_pe_data = _der_sequence(spc_flags + _der_context(0, spc_file))
    spc_attr = _der_sequence(_der_oid(_OID_SPC_PE_IMAGE_DATA) + spc_pe_data)
    digest_algo = _der_sequence(_der_oid(_OID_SHA256) + _der_null())
    digest_info = _der_sequence(digest_algo + _der_octet_string(pe_hash))
    inner_content = spc_attr + digest_info
    return _der_sequence(inner_content), inner_content


def _build_auth_attrs(spc_inner_content):
    """Build authenticated attributes for PKCS#7 signer info."""
    attr_opus = _der_sequence(
        _der_oid(_OID_SPC_SP_OPUS_INFO) +
        _der_set(_der_sequence(b'')))
    attr_ct = _der_sequence(
        _der_oid(_OID_CONTENT_TYPE) + _der_set(_der_oid(_OID_SPC_INDIRECT_DATA)))
    content_hash = hashlib.sha256(spc_inner_content).digest()
    attr_md = _der_sequence(
        _der_oid(_OID_MESSAGE_DIGEST) + _der_set(_der_octet_string(content_hash)))
    attrs = sorted([attr_opus, attr_ct, attr_md], key=lambda x: x)
    return b''.join(attrs)


def _build_pkcs7(pe_hash, cert_der, private_key):
    """Build complete PKCS#7 SignedData for Authenticode."""
    from cryptography.hazmat.primitives import hashes as _hashes
    from cryptography.hazmat.primitives.asymmetric import padding as _padding
    from cryptography import x509 as _x509

    cert = _x509.load_der_x509_certificate(cert_der)
    serial = cert.serial_number
    issuer_der = cert.issuer.public_bytes()

    spc_content, spc_inner = _build_spc_indirect_data(pe_hash)
    content_info = _der_sequence(
        _der_oid(_OID_SPC_INDIRECT_DATA) + _der_context(0, spc_content))
    sha256_algo = _der_sequence(_der_oid(_OID_SHA256) + _der_null())
    digest_algos = _der_set(sha256_algo)
    certificates = _der_context(0, cert_der)

    auth_attrs_content = _build_auth_attrs(spc_inner)
    attrs_for_signing = _der_set(auth_attrs_content)
    signature = private_key.sign(attrs_for_signing, _padding.PKCS1v15(), _hashes.SHA256())

    issuer_and_serial = _der_sequence(issuer_der + _der_integer(serial))
    rsa_algo = _der_sequence(_der_oid(_OID_RSA_ENCRYPTION) + _der_null())

    signer_info = _der_sequence(
        _der_integer(1) + issuer_and_serial + sha256_algo +
        _der_context(0, auth_attrs_content) + rsa_algo +
        _der_octet_string(signature))

    signed_data = _der_sequence(
        _der_integer(1) + digest_algos + content_info + certificates + _der_set(signer_info))

    return _der_sequence(
        _der_oid(_OID_PKCS7_SIGNED_DATA) + _der_context(0, signed_data))


def _build_win_certificate(pkcs7_blob):
    """Build a WIN_CERTIFICATE structure (8-byte aligned) from a PKCS#7 blob."""
    wc_len = (8 + len(pkcs7_blob) + 7) & ~7
    win_cert = struct.pack('<IHH', wc_len, 0x0200, 0x0002) + pkcs7_blob
    win_cert += b'\x00' * (wc_len - len(win_cert))
    return win_cert


def sign_firmware(data_in: bytes, key_path: str = None, cert_path: str = None) -> tuple:
    """
    Sign a PE firmware file for h2offt flashing via CVE-2025-4275.

    Uses certificate injection into SecureFlashCertData NVRAM variable to
    establish trust. Signs with user-provided key pair, or generates a fresh
    RSA-2048 key pair if none provided.

    Args:
        data_in: Input file bytes (PE format firmware)
        key_path: Path to RSA private key PEM file (optional)
        cert_path: Path to X.509 certificate DER file (optional)

    Returns:
        Tuple of (signed_data, key_pem_bytes, cert_der_bytes)
    """
    from cryptography.hazmat.primitives import hashes as _hashes
    from cryptography.hazmat.primitives.asymmetric import rsa as _rsa
    from cryptography.x509 import CertificateBuilder, Name, NameAttribute, NameOID
    from cryptography import x509 as _x509
    from cryptography.hazmat.primitives.serialization import Encoding, load_pem_private_key
    from cryptography.hazmat.primitives import serialization

    data = bytearray(data_in)

    if data[:2] != b'MZ':
        raise ValueError("Not a valid PE file (no MZ header)")
    pe_offset = struct.unpack_from('<I', data, 0x3C)[0]
    if data[pe_offset:pe_offset+4] != b'PE\x00\x00':
        raise ValueError("Invalid PE signature")

    opt_start = pe_offset + 4 + 20
    magic = struct.unpack_from('<H', data, opt_start)[0]
    dd_start = opt_start + (112 if magic == 0x20B else 96)
    secdir_offset = dd_start + 32

    # Step 1: Strip existing PE Authenticode signature
    old_va = struct.unpack_from('<I', data, secdir_offset)[0]
    if old_va > 0 and old_va < len(data):
        data = data[:old_va]

    # Load or generate key pair + certificate
    if key_path and cert_path:
        with open(key_path, 'rb') as f:
            key_pem = f.read()
        key = load_pem_private_key(key_pem, password=None)
        cert_der = _read_cert_der(cert_path)
    elif key_path:
        with open(key_path, 'rb') as f:
            key_pem = f.read()
        key = load_pem_private_key(key_pem, password=None)
        found = _find_signing_cert(key_path)
        if found:
            cert_der = _read_cert_der(found)
        else:
            now = datetime.datetime.now(datetime.timezone.utc)
            subject = issuer = Name([NameAttribute(NameOID.COMMON_NAME, "SD APCB Tool")])
            cert = (CertificateBuilder()
                .subject_name(subject).issuer_name(issuer)
                .public_key(key.public_key())
                .serial_number(_x509.random_serial_number())
                .not_valid_before(now)
                .not_valid_after(now + datetime.timedelta(days=3650))
                .sign(key, _hashes.SHA256()))
            cert_der = cert.public_bytes(Encoding.DER)
    else:
        key = _rsa.generate_private_key(public_exponent=65537, key_size=2048)
        key_pem = key.private_bytes(
            encoding=serialization.Encoding.PEM,
            format=serialization.PrivateFormat.PKCS8,
            encryption_algorithm=serialization.NoEncryption()
        )
        now = datetime.datetime.now(datetime.timezone.utc)
        subject = issuer = Name([NameAttribute(NameOID.COMMON_NAME, "SD APCB Tool")])
        cert = (CertificateBuilder()
            .subject_name(subject).issuer_name(issuer)
            .public_key(key.public_key())
            .serial_number(_x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(now + datetime.timedelta(days=3650))
            .sign(key, _hashes.SHA256()))
        cert_der = cert.public_bytes(Encoding.DER)

    # Step 2: Re-sign the BIOS image and the inner PE
    data = _resign_inner_layers(bytes(data), cert_der, key)

    # Step 3: Sign the outer PE
    return _attach_pe_signature(data, cert_der, key), key_pem, cert_der

# ── DMI / SMBIOS (AMI DmiEdit $DMI Store) ──
AMI_DMI_MAGIC = b'$DMI'
SMBIOS_FIELD_NAMES = {
    (1,0x04):'Manufacturer',(1,0x05):'Product Name',(1,0x06):'Version',(1,0x07):'Serial Number',
    (1,0x08):'UUID',(2,0x04):'Manufacturer',(2,0x05):'Product',(2,0x06):'Version',
    (2,0x07):'Serial Number',(2,0x08):'Asset Tag',(3,0x04):'Manufacturer',(3,0x07):'Serial Number',
}
SMBIOS_TYPE_NAMES = {0:'BIOS Information',1:'System Information',2:'Baseboard Information',
    3:'System Enclosure',4:'Processor',11:'OEM Strings',127:'End-of-Table'}

@dataclass
class DmiRecord:
    smbios_type: int; field_offset: int; flag: int; record_length: int
    data: bytes; offset_in_file: int; raw_bytes: bytes
    @property
    def is_current(self): return self.flag == 0x00
    @property
    def data_str(self): return self.data.rstrip(b'\x00').decode('ascii', errors='replace')
    @property
    def field_name(self): return SMBIOS_FIELD_NAMES.get((self.smbios_type, self.field_offset), f'Field 0x{self.field_offset:02X}')
    @property
    def type_name(self): return SMBIOS_TYPE_NAMES.get(self.smbios_type, f'Type {self.smbios_type}')

def find_dmi_store(data: bytes, allow_empty: bool = False) -> Optional[Tuple[int, int]]:
    pos, candidates = 0, []
    while pos < len(data) - 8:
        idx = data.find(AMI_DMI_MAGIC, pos)
        if idx < 0: break
        rs = idx + 4
        if rs + 5 <= len(data):
            st, fl = data[rs], data[rs+2]
            rl = struct.unpack_from('<H', data, rs+3)[0]
            if st <= 127 and fl in (0x00,0xFF) and 5 < rl < 256:
                scan, end = rs, min(idx+8192, len(data))
                while scan < end - 5:
                    rt, rf = data[scan], data[scan+2]
                    rrl = struct.unpack_from('<H', data, scan+3)[0]
                    if rt > 127 or rf not in (0x00,0xFF) or rrl < 5 or rrl > 256: break
                    scan += rrl
                candidates.append((idx, scan))
        pos = idx + 1
    # Fallback: accept blank $DMI stores (clean images)
    if not candidates and allow_empty:
        pos = 0
        while pos < len(data) - 4:
            idx = data.find(AMI_DMI_MAGIC, pos)
            if idx < 0: break
            scan, end = idx + 4, min(idx + 8192, len(data))
            while scan < end and data[scan] == 0xFF: scan += 1
            if scan > idx + 4: candidates.append((idx, scan))
            pos = idx + 1
    return max(candidates, key=lambda c: c[1]-c[0]) if candidates else None

def parse_dmi_records(data: bytes, store_start: int, store_end: int) -> list:
    records, pos = [], store_start + 4
    while pos < store_end - 5:
        st, fo, fl = data[pos], data[pos+1], data[pos+2]
        rl = struct.unpack_from('<H', data, pos+3)[0]
        if st > 127 or fl not in (0x00,0xFF) or rl < 5 or rl > 256: break
        records.append(DmiRecord(st, fo, fl, rl, data[pos+5:pos+rl], pos, data[pos:pos+rl]))
        pos += rl
    return records

def export_dmi(data: bytes) -> dict:
    result = find_dmi_store(data)
    if result is None:
        raise ValueError("No DMI data found in firmware.\n"
            "Export requires a firmware dump with populated DMI records.\n"
            "Use a raw SPI flash dump from a working (or bricked) device.")
    ss, se = result
    records = parse_dmi_records(data, ss, se)
    export = {'tool_version': APP_VERSION, 'format': 'ami_dmi_store',
              'dmi_store_offset': f'0x{ss:08X}', 'dmi_store_size': se-ss,
              'raw_store_hex': data[ss:se].hex(), 'records': [], 'system_info': {}, 'board_info': {}}
    for r in records:
        export['records'].append({'smbios_type': r.smbios_type, 'type_name': r.type_name,
            'field_offset': f'0x{r.field_offset:02X}', 'field_name': r.field_name,
            'flag': 'current' if r.is_current else 'default', 'record_length': r.record_length,
            'offset': f'0x{r.offset_in_file:08X}', 'raw_hex': r.raw_bytes.hex(), 'data_ascii': r.data_str})
        if r.is_current:
            if r.smbios_type == 1:
                if r.field_offset == 0x07: export['system_info']['serial_number'] = r.data_str
                elif r.field_offset == 0x04: export['system_info']['manufacturer'] = r.data_str
                elif r.field_offset == 0x05: export['system_info']['product_name'] = r.data_str
            elif r.smbios_type == 2:
                if r.field_offset == 0x07: export['board_info']['serial_number'] = r.data_str
                elif r.field_offset == 0x04: export['board_info']['manufacturer'] = r.data_str
                elif r.field_offset == 0x05: export['board_info']['product'] = r.data_str
    return export

def import_dmi(firmware_data: bytearray, dmi_json: dict) -> bytearray:
    if _is_pe_firmware(firmware_data):
        raise ValueError(
            "The target is a firmware update package (.fd), not a raw SPI image.\n"
            "DMI restore needs a raw image, because the result is written with an SPI\n"
            "programmer. Writing a .fd to the chip bricks the device.\n"
            "Use a raw SPI dump as the target.")
    result = find_dmi_store(bytes(firmware_data), allow_empty=True)
    if result is None:
        raise ValueError("No AMI $DMI store found in target firmware.\n"
            "The target file must contain a '$DMI' signature.\n"
            "Supported: raw SPI dumps (.bin)")
    ts, te = result; target_size = te - ts
    source_raw = bytes.fromhex(dmi_json['raw_store_hex'])
    # Find available space (including 0xFF padding after store)
    scan = te
    while scan < len(firmware_data) and firmware_data[scan] == 0xFF: scan += 1
    available = scan - ts
    if len(source_raw) > available:
        raise ValueError(f"Source $DMI store ({len(source_raw)}B) larger than available space ({available}B)")
    firmware_data[ts:ts+len(source_raw)] = source_raw
    if len(source_raw) < available:
        firmware_data[ts+len(source_raw):ts+available] = b'\xFF' * (available - len(source_raw))
    patches = [(ts, f"$DMI store overwritten ({len(source_raw)} bytes)")]
    si, bi = dmi_json.get('system_info', {}), dmi_json.get('board_info', {})
    if si.get('serial_number'): patches.append((ts, f"System Serial: {si['serial_number']}"))
    if bi.get('serial_number'): patches.append((ts, f"Board Serial: {bi['serial_number']}"))
    return patches

# ── GUI ──
C_BG='#1a1b26'; C_BGL='#24283b'; C_BGE='#1f2335'; C_FG='#c0caf5'; C_FGD='#565f89'; C_FGB='#e0e6ff'
C_ACC='#7aa2f7'; C_GRN='#9ece6a'; C_RED='#f7768e'; C_ORG='#ff9e64'; C_CYN='#7dcfff'; C_BDR='#3b4261'
C_BTN='#3d59a1'; C_BTH='#5177c9'

# Text for the "Hidden BIOS Menus" window
HIDDEN_MENU_NOTES = [
    ("Administer Secure Boot", "Turn Secure Boot on or off and manage its keys."),
    ("AMD PBS", "Board options such as PCIe, GPU and voltages. Many are for AMD's test "
                "boards and do nothing useful on a Deck."),
    ("AMD CBS", "CPU, memory timing, GPU and power options. Wrong memory or voltage "
                "settings can stop a Deck from starting."),
    ("Power limit", "The default stays at 15 W. With \"Allow power limits up to 50 W\" ticked, you "
                    "can choose up to 50 W for Fast and Slow PPT in the BIOS. The sustained limit "
                    "is a separate AMD CBS setting, also 15 W by default. More power means more "
                    "heat and less battery life."),
]

class APCBToolGUI:
    def __init__(self, root):
        self.root = root; root.title(APP_TITLE); root.configure(bg=C_BG)
        self.loaded_file = None; self.loaded_data = None; self.blocks = []; self.current_config = ""
        self.detected_device = 'unknown'; self.device_profile = None; self.sd_variant = SteamDeckVariant.UNKNOWN
        # Fix combobox popup list colors (must be before any Combobox creation)
        root.option_add('*TCombobox*Listbox.background', C_BGE)
        root.option_add('*TCombobox*Listbox.foreground', C_FG)
        root.option_add('*TCombobox*Listbox.selectBackground', C_ACC)
        root.option_add('*TCombobox*Listbox.selectForeground', C_BG)
        self._setup_styles(); self._build_ui()

    def _setup_styles(self):
        s = ttk.Style(); s.theme_use('clam')
        s.configure('.', background=C_BG, foreground=C_FG, fieldbackground=C_BGE, bordercolor=C_BDR,
                    darkcolor=C_BG, lightcolor=C_BGL, troughcolor=C_BGE, selectbackground=C_ACC, selectforeground=C_BG, focuscolor=C_ACC)
        for n,kw in [('TFrame',{'background':C_BG}),('TLabel',{'background':C_BG,'foreground':C_FG,'font':('Segoe UI',10)}),
            ('Title.TLabel',{'font':('Segoe UI',14,'bold'),'foreground':C_FGB,'background':C_BG}),
            ('Subtitle.TLabel',{'font':('Segoe UI',10),'foreground':C_FGD,'background':C_BG}),
            ('Section.TLabel',{'font':('Segoe UI',11,'bold'),'foreground':C_ACC,'background':C_BG}),
            ('Status.TLabel',{'font':('Segoe UI',10),'foreground':C_FGD,'background':C_BGL}),
            ('Good.TLabel',{'foreground':C_GRN,'background':C_BGL,'font':('Segoe UI',10,'bold')}),
            ('Warn.TLabel',{'foreground':C_ORG,'background':C_BGL,'font':('Segoe UI',10,'bold')}),
            ('Bad.TLabel',{'foreground':C_RED,'background':C_BGL,'font':('Segoe UI',10,'bold')}),
            ('Info.TLabel',{'foreground':C_CYN,'background':C_BGL,'font':('Segoe UI',10)})]:
            s.configure(n, **kw)
        s.configure('TButton', font=('Segoe UI',10), padding=(16,8), background=C_BTN, foreground=C_FGB, borderwidth=0)
        s.map('TButton', background=[('active',C_BTH),('disabled',C_BGL)], foreground=[('disabled',C_FGD)])
        s.configure('Small.TButton', padding=(10,3), width=0)
        s.configure('Action.TButton', font=('Segoe UI',11,'bold'), padding=(24,10), background=C_GRN, foreground=C_BG)
        s.map('Action.TButton', background=[('active','#b5e685'),('disabled',C_BGL)], foreground=[('disabled',C_FGD)])
        s.configure('TCombobox', fieldbackground=C_BGE, background=C_BGL, foreground=C_FG,
                    arrowcolor=C_FG, selectbackground=C_ACC, selectforeground=C_BG)
        s.map('TCombobox',
              fieldbackground=[('readonly',C_BGE),('disabled',C_BGL),('focus',C_BGE)],
              foreground=[('readonly',C_FG),('disabled',C_FGD),('focus',C_FG)],
              background=[('readonly',C_BGL),('disabled',C_BG)],
              selectbackground=[('readonly',C_ACC)], selectforeground=[('readonly',C_BG)],
              arrowcolor=[('disabled',C_FGD)])
        s.configure('TPanedwindow', background=C_BG)
        s.configure('Sash', sashthickness=6, gripcount=0, sashrelief='flat')
        for w in ['TRadiobutton','TCheckbutton']:
            s.configure(w, background=C_BGL, foreground=C_FG, font=('Segoe UI',10), focuscolor=C_BGL, indicatorcolor=C_BGE)
            s.map(w, indicatorcolor=[('selected',C_ACC)], background=[('active',C_BGL)])

    def _build_ui(self):
        # Header (above the paned split)
        top = ttk.Frame(self.root, padding=(16,12,16,0)); top.pack(fill='x')
        h = ttk.Frame(top); h.pack(fill='x')
        ttk.Label(h, text="SD Memory Mod Tool", style='Title.TLabel').pack(side='left')
        ttk.Label(h, text=f"v{APP_VERSION}", style='Subtitle.TLabel').pack(side='left', padx=(8,0), pady=(4,0))
        ttk.Button(h, text="BIOS Menu Warnings", style='Small.TButton', command=self._show_menu_notes).pack(side='right')
        # Two-column paned layout
        paned = ttk.PanedWindow(self.root, orient='horizontal')
        paned.pack(fill='both', expand=True, padx=16, pady=(4,4))
        self._paned = paned
        # LEFT COLUMN — settings + buttons
        left = ttk.Frame(paned); paned.add(left, weight=0)
        # Button row — packed first so the buttons stay visible in a small window
        br = ttk.Frame(left); br.pack(side='bottom', fill='x', pady=(8,4))
        self.btn_mod = ttk.Button(br, text="Apply Modification", style='Action.TButton', command=self._do_modify, state='disabled'); self.btn_mod.pack(side='left')
        self.btn_ana = ttk.Button(br, text="Analyze Only", command=self._do_analyze, state='disabled'); self.btn_ana.pack(side='left', padx=(8,0))
        # Footer warning
        ft = ttk.Frame(left); ft.pack(side='bottom', fill='x', pady=(4,0))
        ttk.Label(ft, text="Always back up your original BIOS before modifying.", style='Subtitle.TLabel').pack(side='left')
        # File selection row
        ff = ttk.Frame(left); ff.pack(fill='x', pady=(8,8))
        ttk.Button(ff, text="Open BIOS File", command=self._open_file).pack(side='left')
        self.btn_dmi_export = ttk.Button(ff, text="Export DMI", command=self._export_dmi, state='disabled')
        self.btn_dmi_export.pack(side='left', padx=(8,0))
        self.btn_dmi_import = ttk.Button(ff, text="Import DMI", command=self._import_dmi, state='disabled')
        self.btn_dmi_import.pack(side='left', padx=(8,0))
        self.file_label = ttk.Label(ff, text="No file loaded", style='Subtitle.TLabel'); self.file_label.pack(side='left', padx=(12,0))
        # File info panel
        ic = tk.Frame(left, bg=C_BGL, padx=16, pady=12, highlightbackground=C_BDR, highlightthickness=1); ic.pack(fill='x', pady=(0,10))
        r1 = tk.Frame(ic, bg=C_BGL); r1.pack(fill='x')
        self.lbl_fn = ttk.Label(r1, text="--", style='Info.TLabel'); self.lbl_fn.pack(side='left')
        self.lbl_fs = ttk.Label(r1, text="", style='Status.TLabel'); self.lbl_fs.pack(side='right')
        r1b = tk.Frame(ic, bg=C_BGL); r1b.pack(fill='x', pady=(4,0))
        self.lbl_dev = ttk.Label(r1b, text="", style='Status.TLabel'); self.lbl_dev.pack(side='left')
        # Steam Deck variant selector (LCD / OLED) — only enabled when Steam Deck detected
        self.variant_var = tk.StringVar(value="Auto")
        self.variant_combo = ttk.Combobox(r1b, textvariable=self.variant_var,
            values=["Auto", "LCD", "OLED"], state='disabled', width=8, font=('Segoe UI', 9))
        self.variant_combo.pack(side='left', padx=(8, 0))
        self.variant_label = tk.Label(r1b, text="", bg=C_BGL, fg=C_FGD, font=('Segoe UI', 9))
        self.variant_label.pack(side='left', padx=(4, 0))
        self.variant_combo.bind('<<ComboboxSelected>>', self._on_variant_changed)
        r2 = tk.Frame(ic, bg=C_BGL); r2.pack(fill='x', pady=(4,0))
        self.lbl_bl = ttk.Label(r2, text="", style='Status.TLabel'); self.lbl_bl.pack(side='left')
        self.lbl_cf = ttk.Label(r2, text="", style='Status.TLabel'); self.lbl_cf.pack(side='right')
        # Target configuration
        ttk.Label(left, text="Target Configuration", style='Section.TLabel').pack(anchor='w', pady=(4,0))
        ttk.Label(left, text="Sets density and SPD timings for all checked entries below", style='Subtitle.TLabel').pack(anchor='w', pady=(0,4))
        tc = tk.Frame(left, bg=C_BGL, padx=16, pady=12, highlightbackground=C_BDR, highlightthickness=1); tc.pack(fill='x', pady=(0,10))
        self.target_var = tk.IntVar(value=32)
        self.target_radios = {}
        for val, txt, desc in [(32,"32GB Upgrade","Patches SPD for 32GB"),(64,"64GB Upgrade","Patches SPD for 64GB (ROG Ally series)"),(16,"16GB Restore","Restores stock configuration")]:
            rf = tk.Frame(tc, bg=C_BGL); rf.pack(fill='x', pady=(0,4))
            rb = ttk.Radiobutton(rf, text=txt, variable=self.target_var, value=val); rb.pack(side='left')
            self.target_radios[val] = rb
            label = ttk.Label(rf, text=f"-- {desc}", style='Status.TLabel'); label.pack(side='left', padx=(8,0))
            if val == 16: self.restore_label = label
        of = tk.Frame(tc, bg=C_BGL); of.pack(fill='x', pady=(6,0))
        self.magic_var = tk.BooleanVar(value=False)
        ttk.Checkbutton(of, text="Modify APCB magic byte (cosmetic, not required)", variable=self.magic_var).pack(side='left')
        df = tk.Frame(tc, bg=C_BGL); df.pack(fill='x', pady=(4,0))
        tk.Label(df, text="Screen patch:", bg=C_BGL, fg=C_FG, font=('Segoe UI', 10)).pack(side='left')
        self.screen_var = tk.StringVar(value="None")
        screen_options = ["None"] + [p['name'] for p in SCREEN_PROFILES.values()]
        self.screen_combo = ttk.Combobox(df, textvariable=self.screen_var, values=screen_options,
            state='disabled', width=20, font=('Segoe UI', 9))
        self.screen_combo.pack(side='left', padx=(8,0))
        tk.Label(df, text="(Steam Deck LCD only)", bg=C_BGL, fg=C_FGD, font=('Segoe UI', 9)).pack(side='left', padx=(8,0))
        # Boot logo
        lf = self.logo_row = tk.Frame(tc, bg=C_BGL); lf.pack(fill='x', pady=(4,0))
        tk.Label(lf, text="Boot logo:", bg=C_BGL, fg=C_FG, font=('Segoe UI', 10)).pack(side='left')
        self.logo_path = None
        self.logo_button = ttk.Button(lf, text="Choose PNG...", style='Small.TButton', command=self._choose_logo, state='disabled')
        self.logo_button.pack(side='left', padx=(8,0))
        self.logo_preview = ttk.Button(lf, text="Preview", style='Small.TButton', command=self._preview_logo, state='disabled')
        self.logo_preview.pack(side='left', padx=(4,0))
        self.logo_clear = ttk.Button(lf, text="Clear", style='Small.TButton', command=self._clear_logo, state='disabled')
        self.logo_clear.pack(side='left', padx=(4,0))
        self.logo_label = tk.Label(tc, text="", bg=C_BGL, fg=C_FGD, font=('Segoe UI', 9), anchor='w')
        self.logo_window = None
        # Power limit
        pf = tk.Frame(tc, bg=C_BGL); pf.pack(fill='x', pady=(4,0))
        self.power_var = tk.BooleanVar(value=False)
        self.power_check = ttk.Checkbutton(pf, text="Allow power limits up to 50 W (default stays 15 W)",
            variable=self.power_var, state='disabled')
        self.power_check.pack(side='left')
        # Speed setting
        spf = tk.Frame(tc, bg=C_BGL); spf.pack(fill='x', pady=(4,0))
        tk.Label(spf, text="SPD Timings:", bg=C_BGL, fg=C_FG, font=('Segoe UI', 10)).pack(side='left')
        speed_options = [SPEED_PROFILES[k]['name'] for k in sorted(SPEED_PROFILES.keys(), reverse=True)]
        speed_options.append('Custom')
        self.speed_var = tk.StringVar(value='5333 MT/s')
        self.speed_combo = ttk.Combobox(spf, textvariable=self.speed_var, values=speed_options,
            state='disabled', width=14, font=('Segoe UI', 9))
        self.speed_combo.pack(side='left', padx=(8,0))
        tk.Label(spf, text="(SPD timing capability \u2014 actual speed set via CBS/PBS)", bg=C_BGL, fg=C_FGD, font=('Segoe UI', 9)).pack(side='left', padx=(8,0))
        # SPD entry section label
        ttk.Label(left, text="SPD Entries to Modify", style='Section.TLabel').pack(anchor='w', pady=(4,4))
        # SPD entry canvas — fills remaining space
        self.entry_outer = tk.Frame(left, bg=C_BDR, padx=1, pady=1); self.entry_outer.pack(fill='both', expand=True, pady=(0,4))
        self.entry_canvas = tk.Canvas(self.entry_outer, bg=C_BGL, highlightthickness=0, height=100)
        self.entry_scrollbar = ttk.Scrollbar(self.entry_outer, orient='vertical', command=self.entry_canvas.yview)
        self.entry_inner = tk.Frame(self.entry_canvas, bg=C_BGL)
        self.entry_inner.bind('<Configure>', lambda e: self.entry_canvas.configure(scrollregion=self.entry_canvas.bbox('all')))
        self.entry_canvas.create_window((0, 0), window=self.entry_inner, anchor='nw')
        self.entry_canvas.configure(yscrollcommand=self.entry_scrollbar.set)
        self.entry_canvas.pack(side='left', fill='both', expand=True)
        self.entry_scrollbar.pack(side='right', fill='y')
        # Mouse wheel scrolling — only for SPD canvas area (not global)
        self.entry_canvas.bind('<MouseWheel>', self._on_canvas_mousewheel)
        self.entry_inner.bind('<MouseWheel>', self._on_canvas_mousewheel)
        # Placeholder
        self.entry_placeholder = ttk.Label(self.entry_inner, text="  Load a BIOS file to see SPD entries", style='Status.TLabel')
        self.entry_placeholder.pack(anchor='w', padx=8, pady=8)
        self.entry_rows = []
        self.select_all_var = tk.BooleanVar(value=True)
        # Wire global target radio to sync per-entry dropdowns
        self.target_var.trace_add('write', self._sync_target_to_entries)
        # Wire global SPD timings combo to sync per-entry dropdowns
        self.speed_var.trace_add('write', self._sync_speed_to_entries)
        # RIGHT COLUMN — log output
        right = ttk.Frame(paned); paned.add(right, weight=1)
        lh = ttk.Frame(right); lh.pack(fill='x', pady=(8,4))
        ttk.Label(lh, text="Log Output", style='Section.TLabel').pack(side='left')
        ttk.Button(lh, text="Copy", style='Small.TButton', command=self._copy_log).pack(side='right', padx=(4,0))
        ttk.Button(lh, text="Clear", style='Small.TButton', command=self._log_clear).pack(side='right')
        lf = tk.Frame(right, bg=C_BDR, padx=1, pady=1); lf.pack(fill='both', expand=True)
        self.log = scrolledtext.ScrolledText(lf, wrap='none', font=('Consolas',9), bg=C_BGE, fg=C_FG, insertbackground=C_FG,
            selectbackground=C_ACC, selectforeground=C_BG, relief='flat', borderwidth=0, padx=8, pady=8, state='disabled')
        self.log.pack(fill='both', expand=True)
        # Horizontal scrollbar for log (wrap=none)
        log_hscroll = ttk.Scrollbar(lf, orient='horizontal', command=self.log.xview)
        log_hscroll.pack(side='bottom', fill='x')
        self.log.configure(xscrollcommand=log_hscroll.set)
        for t,c in [('info',C_FG),('success',C_GRN),('warning',C_ORG),('error',C_RED),('accent',C_ACC),('cyan',C_CYN),('dim',C_FGD)]:
            self.log.tag_configure(t, foreground=c)
        self.log.tag_configure('header', foreground=C_FGB, font=('Consolas',9,'bold'))
        # Set initial sash position after layout
        def _set_sash():
            # Left 40%, Log 60%, but never cut off the controls on the left
            pw = paned.winfo_width()
            needed = max(w.winfo_rootx() - left.winfo_rootx() + w.winfo_reqwidth()
                         for w in (self.btn_dmi_import, self.power_check))
            paned.sashpos(0, max(int(pw * 0.40), needed + 20))
        self.root.after(100, _set_sash)

    def _log(self, text, tag='info'):
        self.log.configure(state='normal'); self.log.insert('end', text+'\n', tag); self.log.see('end'); self.log.configure(state='disabled')
    def _log_clear(self):
        self.log.configure(state='normal'); self.log.delete('1.0','end'); self.log.configure(state='disabled')
    def _copy_log(self):
        text = self.log.get('1.0', 'end-1c')
        self.root.clipboard_clear(); self.root.clipboard_append(text)

    def _populate_entries(self, entries):
        """Populate the SPD entry editor rows from the first MEMG block's entries."""
        for w in self.entry_inner.winfo_children(): w.destroy()
        self.entry_rows = []
        if not entries:
            ttk.Label(self.entry_inner, text="  No SPD entries found", style='Status.TLabel').pack(anchor='w', padx=8, pady=8)
            return
        # Determine available density options based on device
        if self.device_profile and 64 in self.device_profile.get('memory_targets', []):
            density_options = ['16GB', '32GB', '64GB', 'Custom']
        else:
            density_options = ['16GB', '32GB', 'Custom']
        # Select All checkbox
        sa_frame = tk.Frame(self.entry_inner, bg=C_BGL); sa_frame.pack(fill='x', padx=8, pady=(6,2))
        self.select_all_var.set(False)
        ttk.Checkbutton(sa_frame, text="Select All", variable=self.select_all_var, command=self._toggle_all).pack(side='left')
        # Column headers — same font size (9) and widget types as rows for pixel-perfect alignment
        hdr = tk.Frame(self.entry_inner, bg=C_BGL); hdr.pack(fill='x', padx=8, pady=(4,2))
        _hdr_font = ('Consolas', 9)  # Must match row font size
        _hdr_kw = dict(bg=C_BGL, fg=C_FGD, font=_hdr_font, anchor='w')
        # Checkbox placeholder — real checkbox, same width as row checkboxes
        _hcb = ttk.Checkbutton(hdr, text=''); _hcb.pack(side='left')
        _hcb.state(['disabled'])
        tk.Label(hdr, text='#', width=3, **_hdr_kw).pack(side='left')
        tk.Label(hdr, text='Type', width=7, **_hdr_kw).pack(side='left')
        # Combobox header — same width as row prefix combo
        _hp = ttk.Combobox(hdr, values=['Mfr Prefix'], state='disabled', width=14, font=_hdr_font)
        _hp.set('Mfr Prefix'); _hp.pack(side='left', padx=(2,0))
        # Entry header — same width as row suffix entry
        _hs = tk.Entry(hdr, font=_hdr_font, width=14, bg=C_BGL, fg=C_FGD, relief='flat',
            borderwidth=1, highlightbackground=C_BDR, highlightthickness=1, state='disabled',
            disabledbackground=C_BGL, disabledforeground=C_FGD)
        _hs.pack(side='left', padx=(0,2))
        _hs.configure(state='normal'); _hs.insert(0, 'Module Suffix'); _hs.configure(state='disabled')
        # Density combo header — same width as row density combo
        _hd = ttk.Combobox(hdr, values=['Cap'], state='disabled', width=5, font=_hdr_font)
        _hd.set('Cap'); _hd.pack(side='left', padx=(0,2))
        # Byte6/Byte12 entry headers — same width as row hex entries
        for hdr_text in ['b6', 'b12']:
            _he = tk.Entry(hdr, font=_hdr_font, width=4, bg=C_BGL, fg=C_FGD, relief='flat',
                borderwidth=1, highlightbackground=C_BDR, highlightthickness=1, state='disabled',
                disabledbackground=C_BGL, disabledforeground=C_FGD)
            _he.pack(side='left', padx=(0,1))
            _he.configure(state='normal'); _he.insert(0, hdr_text); _he.configure(state='disabled')
        tk.Label(hdr, text='Current', **_hdr_kw).pack(side='left')
        # Timing column headers (second line)
        thdr = tk.Frame(self.entry_inner, bg=C_BGL); thdr.pack(fill='x', padx=8)
        # Indent to align past checkbox + index
        _thcb = ttk.Checkbutton(thdr, text=''); _thcb.pack(side='left'); _thcb.state(['disabled'])
        tk.Label(thdr, text='', width=3, **_hdr_kw).pack(side='left')
        # SPD Rate combo header — same width as row speed combo
        _hsp = ttk.Combobox(thdr, values=['SPD Rate'], state='disabled', width=12, font=_hdr_font)
        _hsp.set('SPD Rate'); _hsp.pack(side='left', padx=(2,2))
        # Timing byte headers
        for lbl in ['tCK', 'tAA', 'tRCD', 'tRPab', 'tRPpb']:
            _ht = tk.Entry(thdr, font=_hdr_font, width=5, bg=C_BGL, fg=C_FGD, relief='flat',
                borderwidth=1, highlightbackground=C_BDR, highlightthickness=1, state='disabled',
                disabledbackground=C_BGL, disabledforeground=C_FGD)
            _ht.pack(side='left', padx=(0,1))
            _ht.configure(state='normal'); _ht.insert(0, lbl); _ht.configure(state='disabled')
        # Separator
        tk.Frame(self.entry_inner, bg=C_BDR, height=1).pack(fill='x', padx=8, pady=2)
        # Individual entry rows
        for i, e in enumerate(entries):
            enabled_var = tk.BooleanVar(value=False)
            current_density = density_from_bytes(e.byte6, e.byte12)
            density_var = tk.StringVar(value=current_density)
            # Split module name into prefix and suffix
            orig_name = e.module_name or ''
            orig_prefix = ''
            orig_prefix_label = ''
            orig_suffix = orig_name
            for pfx, label in MODULE_NAME_PREFIXES:
                if orig_name.startswith(pfx):
                    orig_prefix = pfx
                    orig_prefix_label = label
                    orig_suffix = orig_name[len(pfx):]
                    break
            prefix_var = tk.StringVar(value=orig_prefix_label)
            suffix_var = tk.StringVar(value=orig_suffix)
            ef = tk.Frame(self.entry_inner, bg=C_BGL); ef.pack(fill='x', padx=8, pady=1)
            # Checkbox
            cb = ttk.Checkbutton(ef, variable=enabled_var)
            cb.pack(side='left')
            # Index
            tk.Label(ef, text=f"[{i+1}]", bg=C_BGL, fg=C_FG, font=('Consolas', 9), width=3, anchor='w').pack(side='left')
            # Type
            tk.Label(ef, text=e.mem_type, bg=C_BGL, fg=C_FGD, font=('Consolas', 9), width=7, anchor='w').pack(side='left')
            # Manufacturer prefix dropdown (shows descriptive labels, maps to 3-char prefix)
            has_name = e.module_name_offset >= 0
            prefix_combo = ttk.Combobox(ef, textvariable=prefix_var, values=MODULE_PREFIX_LABELS,
                state='disabled', width=14, font=('Consolas', 9))
            prefix_combo.pack(side='left', padx=(2,0))
            # Module name suffix entry (constrained)
            field_len = e.module_name_field_len if e.module_name_field_len > 0 else 20
            suffix_entry = tk.Entry(ef, textvariable=suffix_var, font=('Consolas', 9), width=14,
                bg=C_BGE, fg=C_FG, insertbackground=C_FG, relief='flat', borderwidth=1,
                highlightbackground=C_BDR, highlightthickness=1, state='disabled')
            suffix_entry.pack(side='left', padx=(0,2))
            # Validate suffix: printable ASCII only, length constrained by field_len minus prefix (3 chars)
            def _validate_suffix(new_val, fl=field_len, pv=prefix_var):
                # Prefix is always 3 chars regardless of display label
                pfx = MODULE_PREFIX_MAP.get(pv.get(), pv.get())
                max_suf = fl - len(pfx)
                if len(new_val) > max_suf: return False
                return all(0x20 <= ord(c) < 0x7F for c in new_val)
            vcmd = (self.root.register(_validate_suffix), '%P')
            suffix_entry.configure(validate='key', validatecommand=vcmd)
            if not has_name:
                suffix_var.set('(no name field)')
            # Density combobox
            density_combo = ttk.Combobox(ef, textvariable=density_var, values=density_options,
                state='disabled', width=5, font=('Consolas', 9))
            density_combo.pack(side='left', padx=(0,2))
            # Hex byte6/byte12 entry fields for manual editing
            byte6_var = tk.StringVar(value=f"0x{e.byte6:02X}")
            byte12_var = tk.StringVar(value=f"0x{e.byte12:02X}")
            byte6_entry = tk.Entry(ef, textvariable=byte6_var, font=('Consolas', 9), width=4,
                bg=C_BGE, fg=C_FG, insertbackground=C_FG, relief='flat', borderwidth=1,
                highlightbackground=C_BDR, highlightthickness=1, state='disabled')
            byte6_entry.pack(side='left', padx=(0,1))
            byte12_entry = tk.Entry(ef, textvariable=byte12_var, font=('Consolas', 9), width=4,
                bg=C_BGE, fg=C_FG, insertbackground=C_FG, relief='flat', borderwidth=1,
                highlightbackground=C_BDR, highlightthickness=1, state='disabled')
            byte12_entry.pack(side='left', padx=(0,1))
            # Hex validation: 0x prefix + up to 2 hex digits, max 4 chars
            def _validate_hex(new_val):
                if new_val == '': return True
                if len(new_val) > 4: return False
                if new_val.startswith('0x') or new_val.startswith('0X'):
                    return all(c in '0123456789abcdefABCDEF' for c in new_val[2:])
                return all(c in '0123456789abcdefABCDEFxX' for c in new_val)
            hex_vcmd = (self.root.register(_validate_hex), '%P')
            byte6_entry.configure(validate='key', validatecommand=hex_vcmd)
            byte12_entry.configure(validate='key', validatecommand=hex_vcmd)
            # Bidirectional sync: density dropdown → hex fields
            def _on_density_changed(*args, dv=density_var, b6v=byte6_var, b12v=byte12_var):
                val = dv.get()
                if val == 'Custom': return
                try:
                    gb = int(val.replace('GB', ''))
                except ValueError:
                    return
                if gb in MEMORY_CONFIGS:
                    b6v.set(f"0x{MEMORY_CONFIGS[gb]['byte6']:02X}")
                    b12v.set(f"0x{MEMORY_CONFIGS[gb]['byte12']:02X}")
            density_var.trace_add('write', _on_density_changed)
            # Bidirectional sync: hex fields → density dropdown
            def _on_hex_changed(*args, dv=density_var, b6v=byte6_var, b12v=byte12_var):
                try:
                    b6 = int(b6v.get(), 16)
                    b12 = int(b12v.get(), 16)
                except (ValueError, TypeError):
                    return
                for gb, cfg in MEMORY_CONFIGS.items():
                    if cfg['byte6'] == b6 and cfg['byte12'] == b12:
                        if dv.get() != f"{gb}GB":
                            dv.set(f"{gb}GB")
                        return
                if dv.get() != 'Custom':
                    dv.set('Custom')
            byte6_var.trace_add('write', _on_hex_changed)
            byte12_var.trace_add('write', _on_hex_changed)
            # Current capacity label (read-only)
            chip_count = _resolve_chip_count(self.device_profile, self.sd_variant)
            if chip_count is not None:
                cap_info = _capacity_label(e.byte6, e.byte12, chip_count)
            else:
                cap_info = density_from_bytes(e.byte6, e.byte12)
            tk.Label(ef, text=cap_info, bg=C_BGL, fg=C_FGD, font=('Consolas', 8), anchor='w').pack(side='left')
            # --- Timing row (second line per entry) ---
            tf = tk.Frame(self.entry_inner, bg=C_BGL); tf.pack(fill='x', padx=8, pady=(0,2))
            # Indent past checkbox + index (matching header alignment)
            _tcb = ttk.Checkbutton(tf, text=''); _tcb.pack(side='left'); _tcb.state(['disabled'])
            tk.Label(tf, text='', bg=C_BGL, width=3, font=('Consolas', 9)).pack(side='left')
            # Speed dropdown per entry
            current_speed = speed_from_tck(e.tCK_byte)
            speed_options_entry = [SPEED_PROFILES[k]['name'] for k in sorted(SPEED_PROFILES.keys(), reverse=True)] + ['Custom']
            speed_var = tk.StringVar(value=current_speed)
            speed_combo = ttk.Combobox(tf, textvariable=speed_var, values=speed_options_entry,
                state='disabled', width=12, font=('Consolas', 9))
            speed_combo.pack(side='left', padx=(2,2))
            # Timing hex fields: tCK, tAA, tRCD, tRPab, tRPpb
            tCK_var = tk.StringVar(value=f"0x{e.tCK_byte:02X}")
            tAA_var = tk.StringVar(value=f"0x{e.spd_bytes[SPD_BYTE_TAAMIN]:02X}" if len(e.spd_bytes) > SPD_BYTE_TAAMIN else "0x00")
            tRCD_var = tk.StringVar(value=f"0x{e.spd_bytes[SPD_BYTE_TRCDMIN]:02X}" if len(e.spd_bytes) > SPD_BYTE_TRCDMIN else "0x00")
            tRPab_var = tk.StringVar(value=f"0x{e.spd_bytes[SPD_BYTE_TRPABMIN]:02X}" if len(e.spd_bytes) > SPD_BYTE_TRPABMIN else "0x00")
            tRPpb_var = tk.StringVar(value=f"0x{e.spd_bytes[SPD_BYTE_TRPPBMIN]:02X}" if len(e.spd_bytes) > SPD_BYTE_TRPPBMIN else "0x00")
            timing_vars = [tCK_var, tAA_var, tRCD_var, tRPab_var, tRPpb_var]
            timing_widgets = []
            for tv in timing_vars:
                tw = tk.Entry(tf, textvariable=tv, font=('Consolas', 9), width=5,
                    bg=C_BGE, fg=C_FG, insertbackground=C_FG, relief='flat', borderwidth=1,
                    highlightbackground=C_BDR, highlightthickness=1, state='disabled')
                tw.pack(side='left', padx=(0,1))
                tw.configure(validate='key', validatecommand=hex_vcmd)
                timing_widgets.append(tw)
            # Bidirectional sync: speed dropdown → tCK hex field
            def _on_speed_changed(*args, sv=speed_var, tv=tCK_var):
                val = sv.get()
                tck = tck_from_speed(val)
                if tck is not None:
                    tv.set(f"0x{tck:02X}")
            speed_var.trace_add('write', _on_speed_changed)
            # Bidirectional sync: tCK hex field → speed dropdown
            def _on_tck_changed(*args, sv=speed_var, tv=tCK_var):
                try:
                    tck = int(tv.get(), 16)
                except (ValueError, TypeError):
                    return
                label = speed_from_tck(tck)
                if sv.get() != label:
                    sv.set(label)
            tCK_var.trace_add('write', _on_tck_changed)
            # Store row data
            row = {
                'index': i,
                'enabled_var': enabled_var,
                'prefix_var': prefix_var,
                'suffix_var': suffix_var,
                'density_var': density_var,
                'byte6_var': byte6_var,
                'byte12_var': byte12_var,
                'prefix_widget': prefix_combo,
                'suffix_widget': suffix_entry,
                'combo_widget': density_combo,
                'byte6_widget': byte6_entry,
                'byte12_widget': byte12_entry,
                'original_name': orig_name,
                'original_prefix': orig_prefix,
                'original_suffix': orig_suffix,
                'original_density': current_density,
                'max_name_len': field_len,
                'has_name_field': has_name,
                # SPD timing fields
                'speed_var': speed_var,
                'tCK_var': tCK_var,
                'tAA_var': tAA_var,
                'tRCD_var': tRCD_var,
                'tRPab_var': tRPab_var,
                'tRPpb_var': tRPpb_var,
                'speed_widget': speed_combo,
                'timing_widgets': timing_widgets,
                'timing_frame': tf,
                'original_tCK': e.tCK_byte,
                'original_tAA': e.spd_bytes[SPD_BYTE_TAAMIN] if len(e.spd_bytes) > SPD_BYTE_TAAMIN else 0,
                'original_tRCD': e.spd_bytes[SPD_BYTE_TRCDMIN] if len(e.spd_bytes) > SPD_BYTE_TRCDMIN else 0,
                'original_tRPab': e.spd_bytes[SPD_BYTE_TRPABMIN] if len(e.spd_bytes) > SPD_BYTE_TRPABMIN else 0,
                'original_tRPpb': e.spd_bytes[SPD_BYTE_TRPPBMIN] if len(e.spd_bytes) > SPD_BYTE_TRPPBMIN else 0,
            }
            self.entry_rows.append(row)
            # Bind checkbox toggle to enable/disable widgets and sync density/timings from global
            cb.configure(command=lambda v=enabled_var, pw=prefix_combo, sw=suffix_entry,
                         cw=density_combo, b6w=byte6_entry, b12w=byte12_entry,
                         hn=has_name, dv=density_var,
                         scw=speed_combo, tws=timing_widgets, spv=speed_var:
                         self._on_entry_toggle(v, pw, sw, cw, b6w, b12w, hn, dv, scw, tws, spv))
        # Bind mousewheel to all child widgets for scrolling
        self._bind_mousewheel_recursive(self.entry_inner)

    def _on_canvas_mousewheel(self, event: 'tk.Event') -> None:
        """Handle mousewheel scrolling in the SPD entry canvas."""
        self.entry_canvas.yview_scroll(-1 * (event.delta // 120), 'units')

    def _bind_mousewheel_recursive(self, widget: 'tk.Widget') -> None:
        """Bind mousewheel scrolling to widget and all its descendants."""
        widget.bind('<MouseWheel>', self._on_canvas_mousewheel)
        for child in widget.winfo_children():
            self._bind_mousewheel_recursive(child)

    def _on_entry_toggle(self, var: 'tk.BooleanVar', pw: 'tk.Widget',
                         sw: 'tk.Widget', cw: 'tk.Widget',
                         b6w: 'tk.Widget', b12w: 'tk.Widget',
                         has_name: bool, density_var: 'tk.StringVar',
                         scw: 'tk.Widget' = None, tws: list = None,
                         spv: 'tk.StringVar' = None) -> None:
        """Handle per-entry checkbox toggle: enable/disable widgets and sync density/timings."""
        if var.get():
            if has_name:
                pw.configure(state='readonly')
                sw.configure(state='normal', fg=C_FG, insertbackground=C_FG)
            cw.configure(state='readonly')
            b6w.configure(state='normal', fg=C_FG, insertbackground=C_FG)
            b12w.configure(state='normal', fg=C_FG, insertbackground=C_FG)
            row = next((r for r in self.entry_rows if r['density_var'] is density_var), None)
            density_var.set(self._target_density(row))
            # Enable SPD timing widgets
            if scw: scw.configure(state='readonly')
            if tws:
                for tw in tws:
                    tw.configure(state='normal', fg=C_FG, insertbackground=C_FG)
            if spv: spv.set(self.speed_var.get())
        else:
            pw.configure(state='disabled')
            sw.configure(state='disabled', fg=C_FG, insertbackground=C_FG)
            cw.configure(state='disabled')
            b6w.configure(state='disabled')
            b12w.configure(state='disabled')
            # Disable SPD timing widgets
            if scw: scw.configure(state='disabled')
            if tws:
                for tw in tws:
                    tw.configure(state='disabled')

    def _toggle_all(self):
        """Toggle all entry checkboxes and enable/disable widgets."""
        val = self.select_all_var.get()
        speed_str = self.speed_var.get()
        for row in self.entry_rows:
            row['enabled_var'].set(val)
            if val:
                if row['has_name_field']:
                    row['prefix_widget'].configure(state='readonly')
                    row['suffix_widget'].configure(state='normal', fg=C_FG, insertbackground=C_FG)
                row['combo_widget'].configure(state='readonly')
                row['byte6_widget'].configure(state='normal', fg=C_FG, insertbackground=C_FG)
                row['byte12_widget'].configure(state='normal', fg=C_FG, insertbackground=C_FG)
                row['density_var'].set(self._target_density(row))
                # Enable SPD timing widgets
                if 'speed_widget' in row:
                    row['speed_widget'].configure(state='readonly')
                if 'timing_widgets' in row:
                    for tw in row['timing_widgets']:
                        tw.configure(state='normal', fg=C_FG, insertbackground=C_FG)
                if 'speed_var' in row:
                    row['speed_var'].set(speed_str)
            else:
                row['prefix_widget'].configure(state='disabled')
                row['suffix_widget'].configure(state='disabled', fg=C_FG, insertbackground=C_FG)
                row['combo_widget'].configure(state='disabled')
                row['byte6_widget'].configure(state='disabled')
                row['byte12_widget'].configure(state='disabled')
                # Disable SPD timing widgets
                if 'speed_widget' in row:
                    row['speed_widget'].configure(state='disabled')
                if 'timing_widgets' in row:
                    for tw in row['timing_widgets']:
                        tw.configure(state='disabled')

    def _ally_restore(self):
        """True if the global target puts back ASUS's settings."""
        return self.target_var.get() == 16 and self.detected_device in ALLY_DEVICES

    def _target_density(self, row):
        """Return the density the global target gives to an entry row."""
        target = self.target_var.get()
        if row and self._ally_restore(): target = ALLY_STOCK_GB.get(row['original_name'], target)
        return f"{target}GB"

    def _sync_target_to_entries(self, *args):
        """When global target changes, update all checked entries' density dropdowns and hex fields."""
        for row in self.entry_rows:
            if row['enabled_var'].get():
                row['density_var'].set(self._target_density(row))
                # Hex fields are auto-updated by the density_var trace callback

    def _sync_speed_to_entries(self, *args):
        """When global SPD timings dropdown changes, update all checked entries."""
        speed = self.speed_var.get()
        for row in self.entry_rows:
            if row['enabled_var'].get() and 'speed_var' in row:
                row['speed_var'].set(speed)
                # tCK hex field is auto-updated by the speed_var trace callback

    def _on_variant_changed(self, event=None):
        """Handle user changing the Steam Deck variant dropdown."""
        val = self.variant_var.get()
        if val == "LCD":
            self.sd_variant = SteamDeckVariant.LCD
        elif val == "OLED":
            self.sd_variant = SteamDeckVariant.OLED
        else:
            self.sd_variant = SteamDeckVariant.UNKNOWN
        # Update device display name
        if self.sd_variant != SteamDeckVariant.UNKNOWN:
            name = f"Steam Deck ({self.sd_variant.value.upper()})"
        else:
            name = "Steam Deck"
        self.lbl_dev.configure(text=f"Device: {name}", style='Info.TLabel')
        self.variant_label.configure(text="(manually selected)" if val != "Auto" else "(select variant)")
        # Update screen patch dropdown (LCD only, not OLED)
        if self.sd_variant != SteamDeckVariant.OLED:
            self.screen_combo.configure(state='readonly')
        else:
            self.screen_var.set('None')
            self.screen_combo.configure(state='disabled')
        # Re-populate entry rows to update capacity labels
        if self.blocks:
            first_memg = next((b for b in self.blocks if b.is_memg and b.spd_entries), None)
            if first_memg:
                self._populate_entries(first_memg.spd_entries)

    def _open_file(self):
        fp = filedialog.askopenfilename(title="Open BIOS File", filetypes=[("All files","*.*"),("BIOS Files","*.bin *.fd *.rom")])
        if not fp: return
        self._log_clear(); self._log(f"Loading: {fp}", 'accent')
        try:
            with open(fp,'rb') as f: file_data = f.read()
            data = _strip_asus_header(file_data)
        except Exception as e: self._log(f"ERROR: {e}", 'error'); return
        self.loaded_file, self.loaded_data = fp, data
        self.asus_header_removed = data is not file_data
        if self.asus_header_removed: self._log(ASUS_HEADER_NOTE, 'warning')
        fn, fs = os.path.basename(fp), len(data)
        self.file_label.configure(text=fn); self.lbl_fn.configure(text=fn)
        self.lbl_fs.configure(text=f"{fs:,} bytes ({fs/1024/1024:.2f} MB)")
        # Device detection
        self.detected_device = detect_device(data)
        self.device_profile = DEVICE_PROFILES.get(self.detected_device)
        device_name = self.device_profile['name'] if self.device_profile else 'Unknown Device'
        # Steam Deck variant detection (LCD vs OLED)
        self.sd_variant = SteamDeckVariant.UNKNOWN
        if self.detected_device == 'steam_deck':
            self.sd_variant = detect_steam_deck_variant(data, filename=fp)
            self.variant_combo.configure(state='readonly')
            if self.sd_variant == SteamDeckVariant.LCD:
                self.variant_var.set("LCD")
                self.variant_label.configure(text="(auto-detected)")
            elif self.sd_variant == SteamDeckVariant.OLED:
                self.variant_var.set("OLED")
                self.variant_label.configure(text="(auto-detected)")
            else:
                self.variant_var.set("Auto")
                self.variant_label.configure(text="(select variant)")
            if self.sd_variant != SteamDeckVariant.UNKNOWN:
                device_name = f"Steam Deck ({self.sd_variant.value.upper()})"
        else:
            self.variant_combo.configure(state='disabled')
            self.variant_var.set("Auto")
            self.variant_label.configure(text="")
        self.lbl_dev.configure(text=f"Device: {device_name}", style='Info.TLabel')
        self._log(f"Device: {device_name}", 'cyan')
        # Enable/disable 64GB option based on device support
        if self.device_profile and 64 in self.device_profile.get('memory_targets', []):
            self.target_radios[64].configure(state='normal')
        else:
            self.target_radios[64].configure(state='disabled')
            if self.target_var.get() == 64: self.target_var.set(32)
        is_ally = self.detected_device in ALLY_DEVICES
        self.target_radios[16].configure(text="ASUS Restore" if is_ally else "16GB Restore")
        self.restore_label.configure(text="-- " + ("ASUS's own setting for each chip" if is_ally else "Restores stock configuration"))
        # Enable screen patch dropdown only for Steam Deck LCD (not OLED)
        if self.detected_device == 'steam_deck' and self.sd_variant != SteamDeckVariant.OLED:
            self.screen_combo.configure(state='readonly')
        else:
            self.screen_var.set('None')
            self.screen_combo.configure(state='disabled')
        self._clear_logo()
        is_deck = self.detected_device == 'steam_deck'
        self.logo_button.configure(state='normal' if is_deck else 'disabled')
        self.power_var.set(False)
        self.power_check.configure(state='normal' if is_deck else 'disabled')
        # Enable SPD timings dropdown on file load
        self.speed_combo.configure(state='readonly')
        self._log(f"Format: {'PE firmware (.fd)' if data[:2]==b'MZ' else 'Raw SPI dump'}", 'dim')
        self._log("Scanning...", 'dim')
        self.blocks = find_apcb_blocks(data)
        mc = sum(1 for b in self.blocks if b.is_memg); tc = sum(1 for b in self.blocks if b.content_type=='TOKN')
        self.lbl_bl.configure(text=f"APCB: {len(self.blocks)} blocks ({mc} MEMG, {tc} TOKN)")
        if mc == 0:
            self.lbl_cf.configure(text="No MEMG!", style='Bad.TLabel'); self._log("No APCB MEMG blocks found.", 'warning')
            self._populate_entries([])
            self.btn_mod.configure(state='disabled'); self.btn_ana.configure(state='normal')
            self.btn_dmi_export.configure(state='normal'); self.btn_dmi_import.configure(state='normal'); return
        # Populate entry checkboxes from first MEMG block
        first_memg = next((b for b in self.blocks if b.is_memg and b.spd_entries), None)
        self._populate_entries(first_memg.spd_entries if first_memg else [])
        self.current_config = detect_current_config(self.blocks)
        self.lbl_cf.configure(text=f"Config: {self.current_config}", style='Good.TLabel')
        self._log(f"Found {len(self.blocks)} blocks ({mc} MEMG, {tc} TOKN)", 'success')
        self._log(f"Config: {self.current_config}", 'cyan')
        for b in self.blocks:
            if b.is_memg and b.spd_entries:
                lp5 = sum(1 for e in b.spd_entries if e.mem_type == 'LPDDR5')
                lp5x = sum(1 for e in b.spd_entries if e.mem_type == 'LPDDR5X')
                ts = ', '.join(filter(None, [f"{lp5} LPDDR5" if lp5 else "", f"{lp5x} LPDDR5X" if lp5x else ""]))
                self._log(f"\nMEMG @ 0x{b.offset:08X} — {len(b.spd_entries)} SPD entries ({ts}), cksum {'VALID' if b.checksum_valid else 'INVALID'}", 'header')
                chip_count = _resolve_chip_count(self.device_profile, self.sd_variant)
                for i,e in enumerate(b.spd_entries):
                    if chip_count is not None:
                        den = _capacity_label(e.byte6, e.byte12, chip_count)
                    else:
                        den = density_from_bytes(e.byte6, e.byte12)
                    die_info = f"{e.die_count}x{e.die_density}" if e.die_count and e.die_density else '?'
                    self._log(f"  [{i+1}] {e.mem_type:<8} {e.module_name or '(unnamed)':<24} {den:<16}  "
                              f"{e.manufacturer or '?':<8}  {die_info:<8} {e.dev_width:<4} {e.ranks}R  "
                              f"tAA={e.tAA_ns}ns tRCD={e.tRCD_ns}ns", 'dim')
                break
        self.btn_mod.configure(state='normal'); self.btn_ana.configure(state='normal')
        self.btn_dmi_export.configure(state='normal'); self.btn_dmi_import.configure(state='normal')

    def _do_analyze(self):
        if not self.loaded_data: return
        self._log_clear()
        dev_name = self.device_profile['name'] if self.device_profile else 'Unknown Device'
        if self.detected_device == 'steam_deck' and self.sd_variant != SteamDeckVariant.UNKNOWN:
            dev_name = f"Steam Deck ({self.sd_variant.value.upper()})"
        self._log("═"*70, 'header'); self._log("  FULL BIOS ANALYSIS", 'header'); self._log("═"*70, 'header')
        self._log(f"  File: {os.path.basename(self.loaded_file)}", 'info')
        self._log(f"  Size: {len(self.loaded_data):,} bytes", 'info')
        self._log(f"  Device: {dev_name}", 'cyan')
        self._log(f"  Config: {self.current_config}", 'cyan')
        for i,block in enumerate(self.blocks):
            self._log(f"\n{'─'*60}", 'dim')
            self._log(f"  APCB Block {i+1}: {block.content_type}", 'header')
            self._log(f"  Offset: 0x{block.offset:08X}  |  Size: 0x{block.data_size:04X}  |  Checksum: 0x{block.checksum_byte:02X} ({'VALID' if block.checksum_valid else 'INVALID'})",
                      'success' if block.checksum_valid else 'error')
            if block.is_memg and block.spd_entries:
                chip_count = _resolve_chip_count(self.device_profile, self.sd_variant)
                self._log(f"\n  {'#':<4} {'Type':<8} {'Module':<24} {'Mfr':<9} {'Capacity':<16} "
                          f"{'Dies':<8} {'Width':<5} {'Ranks':<6} {'tAA':<8} {'tRCD':<8} {'tRP'}", 'accent')
                self._log(f"  {'─'*105}", 'dim')
                for j,e in enumerate(block.spd_entries):
                    if chip_count is not None:
                        cap = _capacity_label(e.byte6, e.byte12, chip_count)
                    else:
                        cap = density_from_bytes(e.byte6, e.byte12)
                    die_info = f"{e.die_count}x{e.die_density}" if e.die_count and e.die_density else '?'
                    tAA = f"{e.tAA_ns}ns" if e.tAA_ns else '?'
                    tRCD = f"{e.tRCD_ns}ns" if e.tRCD_ns else '?'
                    tRP = f"{e.tRPPB_ns}ns" if e.tRPPB_ns else '?'
                    self._log(f"  {j+1:<4} {e.mem_type:<8} {e.module_name or '—':<24} "
                              f"{e.manufacturer or '?':<9} {cap:<16} "
                              f"{die_info:<8} {e.dev_width:<5} {e.ranks}R    "
                              f"{tAA:<8} {tRCD:<8} {tRP}", 'info')

    def _do_modify(self):
        if not self.loaded_data or not self.loaded_file: return
        # Gather per-entry modifications from editor rows
        entry_mods = []
        for row in self.entry_rows:
            if not row['enabled_var'].get(): continue
            prefix_label = row['prefix_var'].get()
            prefix = MODULE_PREFIX_MAP.get(prefix_label, prefix_label)
            new_name = prefix + row['suffix_var'].get().strip()
            name_to_write = new_name if (row['has_name_field'] and new_name != row['original_name']) else None
            density_val = row['density_var'].get()
            if density_val == 'Custom':
                try:
                    custom_b6 = int(row['byte6_var'].get(), 16)
                    custom_b12 = int(row['byte12_var'].get(), 16)
                except (ValueError, TypeError):
                    messagebox.showerror("Invalid Hex", f"Entry [{row['index']+1}] has invalid density hex values."); return
                mod = {'index': row['index'], 'target_gb': None,
                       'custom_byte6': custom_b6, 'custom_byte12': custom_b12,
                       'new_name': name_to_write}
            else:
                target_gb = int(density_val.replace('GB', ''))
                mod = {'index': row['index'], 'target_gb': target_gb, 'new_name': name_to_write}
            # Collect timing byte modifications if any changed from original
            if 'tCK_var' in row:
                try:
                    timing_tCK = int(row['tCK_var'].get(), 16)
                    timing_tAA = int(row['tAA_var'].get(), 16)
                    timing_tRCD = int(row['tRCD_var'].get(), 16)
                    timing_tRPab = int(row['tRPab_var'].get(), 16)
                    timing_tRPpb = int(row['tRPpb_var'].get(), 16)
                except (ValueError, TypeError):
                    messagebox.showerror("Invalid Hex", f"Entry [{row['index']+1}] has invalid timing hex values."); return
                timing_changed = (
                    timing_tCK != row['original_tCK'] or
                    timing_tAA != row['original_tAA'] or
                    timing_tRCD != row['original_tRCD'] or
                    timing_tRPab != row['original_tRPab'] or
                    timing_tRPpb != row['original_tRPpb']
                )
                if timing_changed:
                    mod['timing'] = {
                        'tCK': timing_tCK, 'tAA': timing_tAA,
                        'tRCD': timing_tRCD, 'tRPab': timing_tRPab, 'tRPpb': timing_tRPpb
                    }
            entry_mods.append(mod)
        if not entry_mods:
            messagebox.showwarning("No Entries Selected", "Select at least one SPD entry to modify."); return
        entries = next((b.spd_entries for b in self.blocks if b.is_memg and b.spd_entries), [])
        if self._ally_restore():
            error = _ally_restore_error(entries, [m['index'] for m in entry_mods])
            if error: messagebox.showerror("Unknown Chip", error); return
        restore = self._ally_restore() and all(
            ALLY_STOCK_GB[entries[m['index']].module_name] == m['target_gb'] for m in entry_mods)
        # Determine output filename from most common target
        targets = [m['target_gb'] for m in entry_mods if m.get('target_gb') is not None]
        if targets:
            primary_target = max(set(targets), key=targets.count)
        else:
            primary_target = None
        sp = Path(self.loaded_file)
        if restore: suffix = '_stock'
        elif primary_target == 64: suffix = '_64GB'
        elif primary_target == 32: suffix = '_32GB'
        elif primary_target == 16: suffix = '_stock'
        else: suffix = '_custom'
        if _is_pe_firmware(self.loaded_data):
            dn = f"{sp.stem}{suffix}.fd"
            ftypes = [("FD firmware (signed)", "*.fd")]
        else:
            dn = f"{sp.stem}{suffix}.bin"
            ftypes = [("BIN files", "*.bin"), ("All files", "*.*")]
        op = filedialog.asksaveasfilename(title="Save Modified BIOS As", initialfile=dn, initialdir=str(sp.parent),
            filetypes=ftypes)
        if not op: return
        if os.path.abspath(op) == os.path.abspath(self.loaded_file): messagebox.showerror("Error","Cannot overwrite input."); return
        output_error = _pe_output_error(self.loaded_data, op)
        if output_error: messagebox.showerror("Wrong File Type", output_error); return
        self._log_clear()
        # Build summary of per-entry changes
        has_custom = any(m.get('target_gb') is None for m in entry_mods)
        unique_targets = sorted(set(targets))
        parts = [f"{t}GB" for t in unique_targets]
        if has_custom: parts.append('Custom')
        target_summary = ', '.join(parts) if parts else 'Custom'
        if restore: target_summary = "ASUS's settings"
        self._log("═"*70, 'header'); self._log(f"  MODIFYING SPD ENTRIES ({target_summary})", 'header'); self._log("═"*70, 'header')
        self._log(f"  Input:  {os.path.basename(self.loaded_file)}", 'info')
        self._log(f"  Output: {os.path.basename(op)}", 'info')
        self._log(f"  Entries: {len(entry_mods)} selected", 'accent')
        for mod in entry_mods:
            name_note = f" → '{mod['new_name']}'" if mod['new_name'] else ''
            density_note = f"{mod['target_gb']}GB" if mod.get('target_gb') else 'Custom'
            timing_note = ''
            if mod.get('timing'):
                t = mod['timing']
                tck_ns = t['tCK'] * SPD_MTB_PS / 1000
                mts = int(2000 / tck_ns) if tck_ns > 0 else 0
                timing_note = f" | SPD tCK: {mts} MT/s (0x{t['tCK']:02X})"
            self._log(f"    [{mod['index']+1}] → {density_note}{name_note}{timing_note}", 'dim')
        if _is_pe_firmware(self.loaded_data):
            self._log(f"  Output: PE firmware (.fd) — will be signed (experimental)", 'dim')
        else:
            self._log(f"  Output: SPI flash ready", 'dim')
        # Resolve screen selection to profile key
        screen_key = self._selected_screen()
        if screen_key:
            self._log(f"  Screen: {SCREEN_PROFILES[screen_key]['name']} patch enabled", 'cyan')
        try:
            data = bytearray(self.loaded_data)
            # Apply screen replacement patch if selected
            if screen_key:
                screen_name = SCREEN_PROFILES[screen_key]['name']
                self._log(f"\n  Applying {screen_name} screen patch...", 'accent')
                screen_patches = patch_screen(data, screen_key)
                if screen_patches:
                    for off, desc in screen_patches:
                        self._log(f"    0x{off:08X}: {desc}", 'dim')
                    self._log(f"  {screen_name}: {len(screen_patches)} patch(es) applied", 'success')
                else:
                    self._log(f"  {screen_name}: This firmware already has this patch", 'warning')
            if self.logo_path:
                self._log(f"\n  Replacing boot logo (takes a few seconds)...", 'accent')
                self.root.update_idletasks()
                logo_patches = patch_logo(data, load_logo(self.logo_path, screen_key))
                for off, desc in logo_patches: self._log(f"    0x{off:08X}: {desc}", 'dim')
                if not logo_patches: self._log(f"  This firmware already has this boot logo", 'warning')
            if self.power_var.get():
                self._log(f"\n  Raising the highest power limit (takes a few seconds)...", 'accent')
                self.root.update_idletasks()
                power_patches = patch_power_limit(data)
                for off, desc in power_patches: self._log(f"    0x{off:08X}: {desc}", 'dim')
                if not power_patches: self._log(f"  This firmware already allows 50 W, with a 15 W default", 'warning')
            mods = modify_bios_data(data, entry_mods, self.magic_var.get(), restore)
            self._log(f"\n  Byte changes: {len(mods)}", 'success')
            for off,old,new in mods: self._log(f"    0x{off:08X}: 0x{old:02X} → 0x{new:02X}", 'dim')
            od = bytes(data)
            # Sign if saving as .fd and input was PE firmware
            signing_info = None
            if op.lower().endswith('.fd') and _is_pe_firmware(self.loaded_data):
                if _check_signing_available():
                    self._log(f"\n  Signing firmware...", 'accent')
                    out_dir = os.path.dirname(op) or '.'
                    key_file = os.path.join(out_dir, 'signing_key.pem')
                    cert_file = os.path.join(out_dir, 'signing_cert.der')
                    existing_key = None
                    # Check for existing key in output directory
                    if os.path.isfile(key_file):
                        reuse = messagebox.askyesno("Reuse Signing Key",
                            f"Found existing signing_key.pem in the output directory.\n\n"
                            f"Reuse this key? (Same certificate stays valid in NVRAM)")
                        if reuse:
                            existing_key = key_file
                            self._log(f"  Reusing existing signing key", 'dim')
                    # Find cert alongside key if reusing
                    cert_path = _find_signing_cert(existing_key) if existing_key else None
                    signed_data, key_pem, cert_der = sign_firmware(od, existing_key, cert_path)
                    od = signed_data
                    _save_signing_files(out_dir, cert_der, None if existing_key else key_pem)
                    self._log(f"  Signed with PE Authenticode", 'success')
                    self._log(f"  Key:  {os.path.basename(key_file)}", 'dim')
                    self._log(f"  Cert: {os.path.basename(cert_file)} (and .esl)", 'dim')
                    signing_info = {'key': key_file, 'cert': cert_file}
                else:
                    self._log(f"\n  WARNING: cryptography library not available, saving unsigned", 'warning')
                    self._log(f"  Install with: pip install cryptography", 'dim')
            with open(op,'wb') as f: f.write(od)
            self._log(f"\n  Verifying...", 'dim')
            vb = find_apcb_blocks(open(op,'rb').read()); ok = True
            # Build per-entry expected config lookup
            expected = {}
            for m in entry_mods:
                if m.get('custom_byte6') is not None:
                    expected[m['index']] = {'byte6': m['custom_byte6'], 'byte12': m['custom_byte12'], 'name': 'Custom'}
                else:
                    expected[m['index']] = MEMORY_CONFIGS[m['target_gb']]
            for b in vb:
                if b.is_memg:
                    if not b.checksum_valid: self._log(f"    FAIL: 0x{b.offset:08X}", 'error'); ok = False
                    elif b.spd_entries:
                        self._log(f"    0x{b.offset:08X}: cksum VALID", 'success')
                        for idx, ecfg in expected.items():
                            if idx < len(b.spd_entries):
                                e = b.spd_entries[idx]; m = e.byte6==ecfg['byte6'] and e.byte12==ecfg['byte12']
                                self._log(f"      [{idx+1}] b6=0x{e.byte6:02X} b12=0x{e.byte12:02X} → {ecfg['name']} [{'OK' if m else 'MISMATCH'}]", 'success' if m else 'error')
                                if not m: ok = False
            if ok:
                self._log(f"\n  ✓ MODIFICATION SUCCESSFUL", 'success')
                dev_name = self.device_profile['name'] if self.device_profile else 'device'
                is_pe = _is_pe_firmware(self.loaded_data)
                if signing_info:
                    flash_msg = ("EXPERIMENTAL: flashing this with h2offt is not confirmed to work, and needs "
                                 "more steps on the Steam Deck. Read 'Firmware Signing' in the README first.")
                    self._log(f"  {flash_msg}", 'success')
                elif is_pe:
                    flash_msg = "Not signed. The Steam Deck is expected to reject this file."
                    self._log(f"  {flash_msg}", 'success')
                else:
                    flash_msg = "Ready for SPI flash."
                    if self.asus_header_removed:
                        flash_msg += (" The ASUS update header was removed. This file does not contain your "
                                      "device's serial number.")
                    self._log(f"  {flash_msg}", 'success')
                msg = f"Modified {len(entry_mods)} entries ({target_summary})!\n\nDevice: {dev_name}\n{op}\n\n{len(mods)} bytes changed."
                if screen_key: msg += f"\n{SCREEN_PROFILES[screen_key]['name']} screen patch applied."
                if self.logo_path: msg += "\nBoot logo replaced."
                if self.power_var.get(): msg += "\nPower limits up to 50 W allowed, default 15 W."
                if signing_info:
                    msg += f"\nSigned with self-signed certificate."
                    msg += f"\nCertificate: {os.path.basename(signing_info['cert'])}"
                    msg += f"\n\n{flash_msg}"
                else:
                    msg += f"\n\n{flash_msg}"
                messagebox.showinfo("Success", msg)
            else:
                self._log(f"\n  ✗ VERIFICATION FAILED", 'error'); messagebox.showerror("Failed","DO NOT flash this file.")
        except Exception as e:
            self._log(f"\n  ERROR: {e}", 'error'); messagebox.showerror("Error", str(e))
            import traceback; self._log(traceback.format_exc(), 'error')

    def _selected_screen(self):
        """Return the profile key of the selected screen patch, or None."""
        return next((key for key, profile in SCREEN_PROFILES.items()
                     if profile['name'] == self.screen_var.get()), None)

    def _choose_logo(self):
        path = filedialog.askopenfilename(title="Choose Boot Logo", filetypes=[("PNG images", "*.png")])
        if not path: return
        try:
            load_logo(path, self._selected_screen())
        except (ValueError, OSError) as e:
            messagebox.showerror("Boot Logo", str(e)); return
        self.logo_path = path
        self.logo_label.configure(text=os.path.basename(path))
        self.logo_label.pack(fill='x', after=self.logo_row)
        self.logo_preview.configure(state='normal')
        self.logo_clear.configure(state='normal')
        self._preview_logo()

    def _clear_logo(self):
        self.logo_path = None
        self.logo_label.pack_forget()
        self.logo_preview.configure(state='disabled')
        self.logo_clear.configure(state='disabled')
        if self.logo_window: self.logo_window.destroy()
        self.logo_window = None

    def _popup(self, title):
        win = tk.Toplevel(self.root, bg=C_BG, padx=16, pady=12)
        win.title(title); win.transient(self.root); win.resizable(False, False)
        win.bind('<Escape>', lambda event: win.destroy())
        return win

    def _preview_logo(self):
        """Show the logo at its size on the screen, scaled down."""
        screen_key = self._selected_screen()
        try:
            png = load_logo(self.logo_path, screen_key)
        except (ValueError, OSError) as e:
            messagebox.showerror("Boot Logo", str(e)); return
        width, height = struct.unpack_from('>II', png, 16)
        screen_w, screen_h = LOGO_MAX_SIZE[screen_key]
        scale = screen_w // 640
        if self.logo_window: self.logo_window.destroy()
        win = self.logo_window = self._popup("Boot Logo Preview")
        canvas = tk.Canvas(win, width=screen_w // scale, height=screen_h // scale, bg='black',
            highlightbackground=C_BDR, highlightthickness=2)
        canvas.pack()
        image = tk.PhotoImage(master=win, data=base64.b64encode(png)).subsample(scale)
        canvas.create_image(2 + screen_w // scale // 2, 2 + screen_h // scale // 2, image=image)
        canvas.image = image    # Tk does not keep a reference
        note = (f"{os.path.basename(self.logo_path)}: {width}x{height}, {len(png):,} of {LOGO_MAX_BYTES:,} bytes\n"
                f"This is the whole {screen_w}x{screen_h} screen, scaled down to fit this window. The logo keeps its full size\n"
                "in the BIOS. The exact position on the Deck is not confirmed.")
        if png[25] == 6: note += "\nTransparent areas may look different on the Deck. A solid background is safer."
        tk.Label(win, text=note, bg=C_BG, fg=C_FG, font=('Segoe UI', 9), justify='left').pack(anchor='w', pady=(8,8))
        ttk.Button(win, text="Close", command=win.destroy).pack(anchor='e')

    def _show_menu_notes(self):
        win = self._popup("Hidden BIOS Menus")
        tk.Label(win, text="Valve hides these menus in the Steam Deck BIOS. This tool does not unlock them.\n"
            "Read this first if your BIOS file already has them unlocked.",
            bg=C_BG, fg=C_ORG, font=('Segoe UI', 10, 'bold'), justify='left').pack(anchor='w', pady=(0,8))
        for name, text in HIDDEN_MENU_NOTES:
            tk.Label(win, text=name, bg=C_BG, fg=C_ACC, font=('Segoe UI', 10, 'bold')).pack(anchor='w')
            tk.Label(win, text=text, bg=C_BG, fg=C_FG, font=('Segoe UI', 10), justify='left',
                wraplength=560).pack(anchor='w', pady=(0,8))
        ttk.Button(win, text="Close", command=win.destroy).pack(anchor='e')

    def _export_dmi(self):
        """Export DMI/SMBIOS data from loaded firmware to JSON file."""
        if not self.loaded_data: return
        try:
            dmi_data = export_dmi(self.loaded_data)
        except ValueError as e:
            self._log(f"DMI Export Error: {e}", 'error')
            messagebox.showerror("DMI Export Error", str(e)); return
        si = dmi_data.get('system_info', {})
        bi = dmi_data.get('board_info', {})
        # Ask for save location
        sp = Path(self.loaded_file)
        default_name = f"{sp.stem}_dmi.json"
        op = filedialog.asksaveasfilename(title="Save DMI Export",
            initialfile=default_name, initialdir=str(sp.parent),
            filetypes=[("JSON files","*.json"),("All files","*.*")])
        if not op: return
        import json
        with open(op, 'w') as f: json.dump(dmi_data, f, indent=2)
        self._log(f"\nDMI exported: {os.path.basename(op)}", 'success')
        self._log(f"  Store: {dmi_data['dmi_store_offset']} ({dmi_data['dmi_store_size']} bytes)", 'dim')
        self._log(f"  Records: {len(dmi_data['records'])}", 'dim')
        if si.get('serial_number'): self._log(f"  System Serial:  {si['serial_number']}", 'cyan')
        if bi.get('serial_number'): self._log(f"  Board Serial:   {bi['serial_number']}", 'cyan')
        self._log(f"  Store this file safely -- it contains your device identity.", 'dim')
        summary = f"Records: {len(dmi_data['records'])}"
        if si.get('serial_number'): summary += f"\nSystem Serial: {si['serial_number']}"
        if bi.get('serial_number'): summary += f"\nBoard Serial: {bi['serial_number']}"
        messagebox.showinfo("DMI Export", f"DMI data exported successfully.\n\n{summary}\n\nSaved to:\n{op}")

    def _import_dmi(self):
        """Import DMI/SMBIOS data from JSON into loaded firmware."""
        if not self.loaded_data or not self.loaded_file: return
        if _is_pe_firmware(self.loaded_data):
            messagebox.showerror("DMI Import",
                "The loaded file is a firmware update package (.fd), not a raw SPI image.\n\n"
                "DMI restore needs a raw SPI dump, because the result is written with an SPI "
                "programmer. Writing a .fd to the chip bricks the device."); return
        # Open DMI JSON
        json_path = filedialog.askopenfilename(title="Open DMI JSON File",
            filetypes=[("JSON files","*.json"),("All files","*.*")])
        if not json_path: return
        import json
        try:
            with open(json_path, 'r') as f: dmi_json = json.load(f)
        except Exception as e:
            messagebox.showerror("Error", f"Failed to read DMI JSON:\n{e}"); return
        # Show what we're importing and confirm
        si = dmi_json.get('system_info', {})
        details = f"Source: {os.path.basename(json_path)}"
        if si.get('serial_number'): details += f"\nSerial: {si['serial_number']}"
        if si.get('uuid'): details += f"\nUUID: {si['uuid']}"
        if not messagebox.askyesno("Confirm DMI Import",
                f"Import DMI data into firmware?\n\n{details}"): return
        # Ask for output path (never modify input)
        sp = Path(self.loaded_file)
        default_name = f"{sp.stem}_dmi_restored.bin"
        op = filedialog.asksaveasfilename(title="Save Firmware with DMI Restored",
            initialfile=default_name, initialdir=str(sp.parent),
            filetypes=[("BIN files","*.bin"),("ROM files","*.rom"),("All files","*.*")])
        if not op: return
        if os.path.abspath(op) == os.path.abspath(self.loaded_file):
            messagebox.showerror("Error", "Cannot overwrite input file."); return
        try:
            data = bytearray(self.loaded_data)
            patches = import_dmi(data, dmi_json)
            with open(op, 'wb') as f: f.write(bytes(data))
            self._log(f"\nDMI imported into: {os.path.basename(op)}", 'success')
            for off, desc in patches:
                self._log(f"  0x{off:08X}: {desc}", 'dim')
            self._log(f"  Flash this file to your device via SPI programmer.", 'success')
            self._log(f"  UEFI settings will recreate automatically on first boot.", 'dim')
            messagebox.showinfo("DMI Import", f"DMI data restored successfully.\n\nOutput: {op}\n\nFlash via SPI programmer.\nUEFI settings recreate on first boot.")
        except Exception as e:
            self._log(f"DMI import error: {e}", 'error')
            messagebox.showerror("DMI Import Error", str(e))

def main() -> None:
    root = tk.Tk()
    root.update_idletasks()
    # Get screen size in Tk's coordinate system
    sw, sh = root.winfo_screenwidth(), root.winfo_screenheight()
    # Tk reports DPI-scaled values (e.g. 2560x1440 for 4K at 150%)
    # Target: ~60% physical screen width, ~80% physical height
    w = int(sw * 0.55)
    h = max(int(sh * 0.75), min(700, sh - 100))    # A Steam Deck screen is 800 high
    x = int(sw * 0.01)
    y = max(10, (sh - h) // 2 - 30)
    root.geometry(f"{w}x{h}+{x}+{y}")
    root.minsize(700, 500)
    APCBToolGUI(root); root.mainloop()

if __name__ == '__main__':
    main()
