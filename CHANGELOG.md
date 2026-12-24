# Changelog

All notable changes to the APCB Memory Mod Tool.

## [2.1.0] - 2026-12-23

### Added
- **Custom boot logo (experimental)** -- `--logo`, the interactive `LOGO` command and a GUI button replace the Steam Deck boot logo with a PNG. The README lists the size limits. The GUI shows a preview. It is untested on hardware.
- **Power limits up to 50 W (experimental)** -- `--raise-power-limit`, the interactive `POWER` command and a GUI checkbox raise the maximum for the Fast and Slow PPT limits in the Steam Deck BIOS menu from 15 W to 50 W. The default stays at 15 W. It also resets the default to 15 W in BIOS files where it was raised to 50 W. AMD's separate sustained limit is not changed. It is untested on hardware.
- **BIOS menu warnings in the GUI** -- A "BIOS Menu Warnings" window explains what Secure Boot, AMD PBS and AMD CBS can do.
- **README notes on the hidden BIOS menus** -- What Secure Boot, AMD PBS and AMD CBS hold, and how they are hidden. The tool does not change them.

### Fixed
- **ROG Ally files made from an ASUS download could brick the device** -- These downloads start with a 2,048-byte update header. The tool kept it, but said the file was ready for an SPI programmer, and the README used such a file as its example. Written to the chip, everything is shifted and the Ally does not start. The header is now left out, so the saved file is a raw chip image. Files made by 2.0.2 or earlier can be opened and saved again to repair them. Dumps read from a chip were not affected.
- **ROG Ally restore now puts back ASUS's settings** -- `--target 16` set every chip entry to the 16 GB values, but ASUS uses other values for some chips, including a 24 GB one on the Ally X. It now restores ASUS's value for each chip, and stops if it does not know a chip. The GUI option is called "ASUS Restore", and interactive mode has a `RESTORE` command.
- **The inner signatures in a signed `.fd` are now correct** -- This was the known issue in 2.0.2. A Steam Deck `.fd` contains a second signed program, and what looked like a BIOSCR2 signature is that program's own Authenticode signature. The tool now signs the BIOS image (BIOSCER), then the inner program, then the `.fd` itself. The method reproduces a stock Valve `.fd` byte for byte when given Valve's signatures. Whether a Steam Deck accepts the result is still untested.
- **The size of the inner program is no longer changed** -- The tool treated size fields in the IFLASH records as flags, which made the inner program 48 bytes too long.
- **A signing key of the wrong size gives a clear error** -- The BIOSCER record holds an RSA-2048 signature, so other key sizes are refused and no file is written.
- **DeckHD and DeckSight patches rebuilt (issue #48)** -- The old patch changed the embedded controller firmware without updating its checksum, left out the panel startup commands and timing, replaced an EDID it should not have, and erased the `$CHACHANI` marker next to the version string. The new patch makes the same controller changes as DeckSight r04 and a published DeckHD build, and on F7A0133 it checks that the result matches them exactly. It is still untested on hardware.

### Changed
- **Screen patches need a stock BIOS from F7A0108 to F7A0133** -- Other or already modified controller firmware is refused, and no file is written.
- **The GUI fits small screens** -- The left column no longer cuts off its buttons, the main buttons stay visible in a small window, and the window opens taller on a Steam Deck's 1280x800 screen.
- **The DeckSight version tag is now ` DS`** -- This matches DeckSight's own firmware.

Files made with 2.0.2 or earlier that are signed or have a screen patch should be made again from the original BIOS.

## [2.0.2] - 2026-12-23

### Fixed
- **DMI restore no longer accepts `.fd` files (issue #48)** -- `dmi-import` and the GUI's Import DMI took a `.fd` update package as the target, then said to write the result with an SPI programmer. The README recovery steps said the same. The result was still a `.fd` package, so writing it to the chip would brick the device. Both now require a raw SPI image, and the README steps are corrected.
- **A `.fd` input can no longer be saved as `.bin` (issue #48)** -- The CLI and GUI now refuse any output name that does not end in `.fd` when the input is a `.fd` package. The GUI save dialog no longer offers "BIN files (SPI)" for these files.
- **CLI signing no longer crashes** -- `sd_apcb_tool.py` was missing the `datetime` and `hashlib` imports since signing was restored in 2.0.0, so saving a `.fd` from the CLI stopped with a `NameError` before writing the file.
- **`secureflash_resign.py` wrote invalid signatures** -- It hashed the wrong bytes, so the signature on `isflash.bin` could never verify. It now uses the same signing code as the main tool.
- **One certificate is used throughout** -- The certificate was never saved, so reusing a key or running `secureflash_resign.py` created a new one that did not match the signed firmware. The tool now saves `signing_cert.der` and reuses it with its key. `secureflash_resign.py` stops if the certificate is missing or belongs to another key.
- **`secureflash_resign.py` no longer leaves a half-finished setup** -- If an NVRAM or `isflash.bin` write fails, it undoes its changes and exits with an error. Before, it could report success without `SecureFlashSetupMode` being set. It also replaces NVRAM variables left from an earlier run.
- **Signed `.fd` files no longer have an overlapping section** -- The new internal signature is smaller than the stock one, and the tool cut out the unused space without updating the section header. The last section then ran into the signature table. The space is now zero-padded like the stock file, and the section grows if a signature is larger.

### Changed
- **Signing messages** -- The CLI and GUI no longer say a signed `.fd` is ready for h2offt once the `.esl` is copied into NVRAM. They now say this route is experimental and point to the README.
- **README signing section rewritten (issue #46)** -- It pointed to `signing/` scripts that no longer exist and described h2offt flashing as working. It now says that route is experimental and unconfirmed, and lists what it needs.
- **README screen patches marked experimental (issue #48)** -- Removed the claim that the patch is the same as what the screen vendors do.
- Version bumped to 2.0.2 in all files

### Known issue
- **The internal signature (`_IFLASH_BIOSCR2`) in a signed `.fd` is not correct** -- Its hash covers bytes that the new signature then replaces, so it cannot be verified. The correct method is not known, and neither is whether h2offt checks it. This does not affect raw SPI dumps.

## [2.0.1] - 2026-12-17

### Fixed
- **CLI no longer mislabels `.fd` output as SPI-flashable (issue #48)** -- The `modify` command and the interactive REPL always printed "Flash via SPI programmer." and defaulted the output name to `.bin`, even when the input was a PE firmware update package (`.fd`). A `.fd` is never converted to a raw SPI image, so writing it to the flash chip with a programmer bricks the device. CLI flash guidance now branches on the actual output format (via `_is_pe_firmware`), matching the GUI: PE output is directed to the manufacturer tool (h2offt) with an explicit "do not SPI-flash" warning, and the interactive default output extension follows the input (`.fd` stays `.fd`). Added shared `_flash_guidance()` helper used by both CLI paths.

### Changed
- Version bumped to 2.0.1 in all files

## [2.0.0] - 2026-03-01

### Added
- **PE Authenticode signing restored** -- Full firmware signing support via CVE-2025-4275 (Hydroph0bia) certificate injection. When saving as `.fd`, the tool automatically signs the firmware with a self-signed RSA-2048 certificate and generates an EFI_SIGNATURE_LIST (ESL) blob for NVRAM injection. This enables flashing modified firmware via h2offt on Steam Deck without needing the Insyde QA.pfx private key.
- **`--sign` CLI flag** -- Explicitly request firmware signing regardless of output file extension.
- **`--signing-key` CLI option** -- Use an existing RSA private key PEM file instead of generating a fresh key pair each time.
- **Auto-sign for `.fd` output** -- When the output file has a `.fd` extension, signing is automatically enabled for PE firmware files. Default `.bin` output remains unsigned (SPI programmer path).
- **`signing/secureflash_check.py`** -- NVRAM vulnerability scanner that checks whether a device is vulnerable to CVE-2025-4275 SecureFlash certificate injection. Detects Insyde H2O firmware via multiple signals (vendor string, h2offt presence, SecureFlash NVRAM variables, F7 version prefix). Recognizes both Steam Deck LCD (Jupiter) and OLED (Galileo) codenames.
- **Inline `build_esl()` function** -- EFI_SIGNATURE_LIST builder available in both CLI and GUI for generating NVRAM injection blobs alongside signed firmware.
- **GUI signing integration** -- GUI automatically signs when saving as `.fd`, generates key + ESL files, and shows signing status in the log and success dialog with NVRAM injection instructions.
- **`signing/secureflash_flash.py`** -- Guided flash utility for Steam Deck. Interactive step-by-step flow: auto-detects `.fd` and `.esl` files, injects certificate into NVRAM, flashes via h2offt. Supports `--revert` to remove injected certificate.

### Changed
- **Standardized signing filenames** -- Key and ESL files now use fixed names (`signing_key.pem`, `signing_cert.esl`) in the output directory, making the keypair reusable across firmware builds. If an existing key is found, the tool asks whether to reuse it.
- **GUI save dialog** -- PE firmware files now default to `.fd` extension with "FD firmware (signed)" as the first file type option. Non-PE files continue defaulting to `.bin`.
- Version bumped to 2.0.0 in all files (major feature: firmware signing)
- `hashlib` and `datetime` imports restored (needed by signing code)
- `cryptography` library is optional but recommended for signing (pure-Python RSA fallback available in key generation tools)

### Technical Notes
- Three integrity layers handled during signing: _IFLASH_BIOSCER (proprietary hash, preserved), _IFLASH_BIOSCR2 (internal PKCS#7, re-signed), PE Security Directory (standard Authenticode, re-signed)
- _IFLASH flag transformations match DeckHD-proven QA mode values
- Self-check verifies Authenticode hash round-trips correctly after signing
- Signing falls back gracefully to unsigned output if `cryptography` library is unavailable

## [1.9.0] - 2025-03-01

### Added
- **SPD timing editor (GUI)** -- Per-entry editing of SPD timing bytes (tCK, tAA, tRCD, tRPab, tRPpb) with speed preset dropdown (8000/5333/4000/3200 MT/s) and raw hex fields. Global "SPD Timings" dropdown syncs to all checked entries. Dropdown and hex fields stay in bidirectional sync (changing one updates the other). Note: SPD timing bytes describe the chip's timing capabilities; actual memory speed is controlled by CBS/PBS UEFI settings, not by SPD data.
- **Steam Deck LCD/OLED variant detection** -- Firmware analysis distinguishes LCD (F7A) and OLED (F7G) variants, showing chip count info (LCD: 4 packages, OLED: 2 packages) in the GUI.
- **Hex byte editing** -- Direct hex field editing for density bytes (byte[6], byte[12]) with bidirectional sync to the capacity dropdown.

### Changed
- Version bumped to 1.9.0 in all files
- README updated with SPD timing documentation, CBS/PBS speed clarification, and new "SPD Timing vs Actual Speed" technical section

## [1.8.0] - 2025-02-22

### Removed
- **All PE Authenticode signing code deleted** -- ~715 lines removed from CLI and GUI. Hardware testing proved signing requires Insyde's private QA.pfx key which is not publicly available. The signing code was dead weight and has been permanently removed.
- `hashlib` and `datetime` imports no longer needed (were only used by signing)
- `cryptography` package reference removed from documentation

### Fixed
- **Output message no longer says "SPI flashable" for .fd firmware files** -- `.fd` files are PE firmware packages that must be flashed via the manufacturer's update tool (e.g. h2offt), not SPI programmer. Output messages now correctly distinguish between `.fd` ("Flash via manufacturer tool") and `.bin` ("Ready for SPI flash").
- **GUI preserves original file extension** -- `.fd` input now defaults to `.fd` output (was always `.bin`)

### Changed
- **"Density" column renamed to "Capacity"** -- now shows per-package capacity info (e.g., "4x 8GB" instead of "32GB"). Reduces user confusion about what the SPD configuration represents.
- **Per-device chip count info added** -- Steam Deck LCD: 4 packages, OLED: 2 packages, ROG Ally/Ally X: 4 packages. Steam Deck shows both variants (e.g., "4x4GB/2x8GB").
- Device types and memory targets available as Python enums (`DeviceType`, `MemoryTarget`) for type safety
- Mutable list constants converted to immutable tuples (`ALL_SPD_MAGICS`, `MEMG_OFFSET_*`, `memory_targets`)
- SPD byte offsets use named constants (`SPD_BYTE_PKG_TYPE`, `SPD_BYTE_MODULE_ORG`, etc.) instead of magic numbers
- GUI functions have complete type annotations
- GUI event handlers (`_on_canvas_mousewheel`, `_bind_mousewheel_recursive`, `_on_entry_toggle`) extracted from inline closures to proper class methods
- Version bumped to 1.8.0 in all files

## [1.7.1] - 2025-02-19

### Fixed
- **DMI import now works with stock `.fd` firmware files** -- Stock firmware ships with an empty `$DMI` store (all 0xFF after magic). `find_dmi_store()` now accepts blank stores when importing, so users can import DMI data directly into a stock `.fd` file without needing a second SPI dump.
- **GUI DMI export** fixed key references (`dmi_region_offset` → `dmi_store_offset`, `tables` → `records`)

### Improved
- CLI `dmi-export` now shows guidance: "Store this file safely" and "Use dmi-import to restore"
- CLI `dmi-import` now says "Flash this file via SPI programmer" and "UEFI settings recreate on first boot"
- GUI export/import messages improved with same guidance
- README DMI section rewritten with clear unbricking workflow, preventive backup guide, and supported file type table
- Error messages now clarify that both `.bin` and `.fd` files work as import targets

## [1.7.0] - 2025-02-19

### Added
- **DMI/SMBIOS backup & restore** -- New `dmi-export` and `dmi-import` CLI commands for brick recovery. Exports device identity (serial number, board serial, OEM calibration strings) from an SPI flash dump to JSON, and imports it back into a clean BIOS image. Automates the hex-editor recovery process documented at stanto.com.
  - Parses AMI DmiEdit `$DMI` store format (the actual format used in Steam Deck SPI flash)
  - Decodes SMBIOS Type 1 (System Serial), Type 2 (Board Serial), Type 11 (OEM Strings/calibration data)
  - Human-readable JSON export with raw hex for exact byte-level restoration
  - GUI: "Export DMI" and "Import DMI" buttons in the file toolbar
- **GUI two-column layout** -- Settings (file selection, target config, SPD entries, action buttons) on the left, log output on the right. Resizable divider between columns. Fixes issue where Apply/Analyze buttons were hidden below the visible window on smaller screens.
- **GUI dark theme combobox fix** -- Screen patch, density, and module prefix dropdowns now render correctly in dark theme on Windows (readonly and disabled states show proper dark background with light text)

### Removed
- **`--sign` CLI flag removed** -- PE Authenticode signing is no longer available as a user-facing feature. Hardware testing on OLED Steam Deck (F7G0110 onto F7G0112) conclusively proved that h2offt performs full cryptographic validation against Insyde's QA Certificate. Four test variants were flashed:
  - **T4 (unmodified stock):** Passed -- confirms the test methodology works
  - **T3 (only _IFLASH flags changed):** Failed -- even single-byte flag changes break validation
  - **T1 (re-signed with self-signed cert):** Failed -- h2offt rejects unknown certificate identities
  - **T2 (re-signed with DeckHD's QA cert, mismatched RSA key):** Failed -- h2offt verifies the actual RSA signature, not just cert identity
- **GUI signing checkbox removed** -- No longer shown in the interface
- **`supports_signing` removed from device profiles** -- All devices now show SPI programmer as the flash method
- **`cryptography` package no longer required** -- The tool runs on Python standard library only

### Changed
- **Default output extension is now `.bin`** -- since signing is removed and all flashing is via SPI programmer, output files default to `.bin` instead of preserving the input extension. File dialogs accept both `.bin` and `.fd` for input.
- GUI window default size: 1100x720 (was 920x800), minimum 900x550 (was 700x600)
- GUI mouse wheel scrolling scoped to SPD canvas only (was global, interfered with log scrolling)
- All devices (including Steam Deck) now show "Flash via SPI programmer" as the flash method
- Success messages say "Ready for SPI flash" instead of showing h2offt commands
- README updated: removed all signing references, added "Why no h2offt signing?" and "DMI Backup & Restore" sections
- SteamOS setup simplified (no venv or pip install needed)

### Technical Notes
- DMI functions (`find_dmi_store`, `parse_dmi_records`, `export_dmi`, `import_dmi`) added to both CLI and GUI files (following the existing single-file-script pattern)
- `DmiRecord` dataclass stores smbios_type, field_offset, flag (current/default), data bytes, and file offset per record
- Steam Deck firmware uses AMI DmiEdit `$DMI` store format (NOT standard SMBIOS entry points). Standard `_SM_`/`_SM3_`/`_DMI_` entry points don't exist in SPI flash — SMBIOS tables are generated at runtime by UEFI. The `$DMI` store at ~0x6A4000 holds the per-field overrides that DXE drivers read to populate runtime tables.
- DMI record format: type(1) + field_offset(1) + flag(1, 0x00=current, 0xFF=factory_default) + length(2, little-endian) + data(variable). Each field stored twice (current + default).
- DMI export requires raw SPI flash dump (16MB), not `.fd` update files
- All signing functions were preserved in v1.7.0 but **permanently removed in v1.8.0** since the QA.pfx private key is not publicly available.
- DeckHD succeeds with h2offt because they possess Insyde's QA private key (`QA.pfx`), used with `iEFIFlashSigner.exe`. This key is not publicly available.
- The QA Certificate: CN="QA Certificate.", RSA-2048, sha256WithRSA, self-signed, created 2012-04-13, valid until 2039-12-31.

## [1.6.1] - 2025-02-19

### Fixed
- **3-layer firmware signing for h2offt** -- Steam Deck firmware has three integrity layers that all must be updated for h2offt to accept modified firmware. Previous versions only handled layer 3 (PE Authenticode). Analysis of DeckHD's firmware revealed that it uses Insyde's QA Certificate (CN="QA Certificate."), a pre-trusted key in h2offt's validation chain:
  - **`_IFLASH` flags bytes** -- All 6 `_IFLASH` structures in the firmware have a flags byte at offset `+0x0F` that controls h2offt's validation mode. DeckHD modifies 5 of 6 flags (verified across 3 firmware versions). Our code now applies the same per-structure transformations: `_IFLASH_DRV_IMG` (`0x80→0x88`), `_IFLASH_BIOSIMG` 2nd (`0x20→0x08`), `_IFLASH_INI_IMG` (`0x80→0x68`), `_IFLASH_BIOSCER` (`0x20→0x08`), `_IFLASH_BIOSCR2` (`0x20→0x08`). The 1st `_IFLASH_BIOSIMG` (`0x00`) is left unchanged. Additionally, `_IFLASH_DRV_IMG` has a **second flag byte at `+0x13`** that DeckHD also sets to match the new `+0x0F` value (`0x68→0x88` on LCD, `0x78→0xA8` on OLED). Byte-level comparison confirmed this is the only non-signing difference between our output and DeckHD in `_IFLASH` headers.
  - **`_IFLASH_BIOSCER` (layer 1)** -- Internal hash at firmware body offset. Hash algorithm is proprietary and unknown; hash is now preserved from stock firmware instead of being recomputed (diagnostic testing confirmed no SHA-256 candidate matched DeckHD's stored hash).
  - **`_IFLASH_BIOSCR2` (layer 2)** -- Internal Authenticode signature (WIN_CERTIFICATE/PKCS#7) embedded in firmware body. Now re-signed with our self-signed certificate. Firmware body resized to maintain layout invariant: `SizeOfImage == SecDir VA == BIOSCR2 WC end` (zero gap between BIOSCR2 and PE cert). Uses the full BIOSCR2 slot size (cert offset to SizeOfImage) rather than the WIN_CERTIFICATE `dwLength` field, which correctly handles OLED firmware that has zero-padding between the BIOSCR2 WC and the PE cert. DeckHD follows the same zero-gap invariant.
  - **PE Security Directory (layer 3)** -- Standard PE Authenticode. Recomputed last so it covers the updated layers 1 and 2.
- **PE Authenticode signing rewritten** -- Fixed 4 bugs that caused h2offt to reject custom-signed firmware:
  - **messageDigest hash** -- Was hashing the full DER encoding (with SEQUENCE tag/length) instead of the content octets only per RFC 2315 Section 9.3. This produced a completely wrong hash, causing signature verification to fail.
  - **SpcSpOpusInfo encoding** -- Was putting an OID inside the structure; should be an empty SEQUENCE per Authenticode spec.
  - **SPC value EXPLICIT tag** -- Missing `[0] EXPLICIT` wrapper on `SpcAttributeTypeAndOptionalValue.value` field.
  - **PE hash algorithm** -- Replaced linear hash with proper section-based Authenticode hashing (headers, sections sorted by PointerToRawData, trailing data). Produces identical results for contiguous firmware but is now spec-compliant for all PE layouts.
- **PKCS#7 structure matched to DeckHD** -- ASN.1 comparison of our PKCS#7 output vs DeckHD's revealed structural encoding differences causing h2offt rejection:
  - **SPC_PE_IMAGE_DATA encoding** -- Our BIT STRING had 2 bytes (`00 00`), DeckHD uses 1 byte (`00`). Our SpcLink was 28 zero bytes, DeckHD uses an empty `[0] PRIMITIVE`. We also had an extra `[0] EXPLICIT` wrapper around the SPC value that DeckHD omits.
  - **Authenticated attributes** -- We included 4 attributes (contentType, signingTime, opusInfo, messageDigest) in arbitrary order. DeckHD uses only 3 (opusInfo, contentType, messageDigest — no signingTime), DER-sorted by raw byte value as required for SET OF encoding.
  - **BIOSCER hash preserved** -- Diagnostic testing of 15+ SHA-256 candidates (various regions, zeroing strategies) found zero matches with DeckHD's stored BIOSCER hash. The algorithm is proprietary, so we now preserve the original hash bytes instead of overwriting them.
- **Signing self-check** -- After signing, the tool re-computes the Authenticode hash on the output and verifies it matches, catching any future regressions.

### Technical Notes
- The v1.2.0 "hardware-verified" claim was a false positive: flashing the same BIOS version provided no visible way to confirm the flash actually took effect. Testing with a different version (F7G0110 onto F7G0112) confirmed the old signing never worked.
- Signing order of operations: strip old PE cert → generate RSA-2048 self-signed cert → set flags → preserve BIOSCER hash → re-sign BIOSCR2 → compute PE Authenticode hash → build PE PKCS#7 → append WIN_CERTIFICATE → PE checksum → self-check.
- `_find_iflash_structures()` scans for `_IFLASH_BIOSCER` and `_IFLASH_BIOSCR2` magic bytes. Only Steam Deck `.fd` files have these; ROG Ally firmware uses SPI flash (no signing needed).
- `_build_win_certificate()` extracted as helper for building 8-byte-aligned WIN_CERTIFICATE from PKCS#7 blob (used for both BIOSCR2 and PE cert).
- `_build_pkcs7()` extracted as reusable PKCS#7 builder (used for both BIOSCR2 and PE cert).
- Both CLI and GUI signing implementations updated (GUI has minified copy with identical 3-layer logic).
- The messageDigest bug alone was sufficient to cause rejection -- stripping the 2-byte SEQUENCE tag/length from the hash input produces a completely different SHA-256 digest.
- OLED stock firmware (F7G) has 16 bytes of zero padding between the BIOSCR2 WIN_CERTIFICATE and SizeOfImage. LCD stock (F7A) has no padding. The resize logic uses `len(data) - bioscr2_cert_off` (the full slot) instead of the WC `dwLength` to ensure both formats collapse to zero-gap after re-signing.

## [1.6.0] - 2025-02-17

### Added
- **Interactive CLI (DiskPart-style)** -- Run `modify` without `--target` to enter a nested REPL with per-entry control. Main menu, SPD submenu, and Screen submenu with context-sensitive prompts (e.g. `APCB [Steam Deck] SPD [Entry 3] >`).
- **Per-entry SPD editing in CLI** -- `SELECT`, `SET DENSITY`, `SET NAME`, `DESELECT` commands for individual SPD entries with full manufacturer prefix validation.
- **Screen replacement patching** -- New `SCREEN` submenu (CLI) and dropdown (GUI) for aftermarket screen support on Steam Deck LCD:
  - **DeckHD 1200p** -- IPS LCD, 1200x1920 @ 60Hz (16:10)
  - **DeckSight OLED** -- AMOLED, 1080x1920 @ 60/80Hz (16:9)
  - Replaces EDID block and tags `$BVDT$` version strings (same process as vendors)
- **CLI `--screen` flag** -- Batch mode screen patching: `--screen deckhd` or `--screen decksight`
- **CLI `--deckhd` shortcut** -- Convenience alias for `--screen deckhd`
- **No-args launch** -- Running `sd_apcb_tool.py` with no arguments prompts for file paths and enters interactive mode
- **Windows transient window detection** -- Uses `GetConsoleProcessList` to detect double-clicked windows and pause before exit so output is readable
- **`?` help shortcut** -- Type `?` at any interactive prompt to show context-sensitive help
- **K3LK7K70BM density mapping** -- Samsung LPDDR5 16GB module now shows correct density instead of `?`

### Changed
- CLI `--target` is now optional for `modify` command (omit for interactive mode, include for batch mode)
- GUI: DeckHD checkbox replaced with screen replacement dropdown (None / DeckHD 1200p / DeckSight OLED)
- GUI: `patch_deckhd()` refactored to generic `patch_screen(data, screen_key)` using `SCREEN_PROFILES` dict
- README.md overhauled with full interactive CLI documentation, command tables, session walkthrough, and screen patching guide

### Technical Notes
- Interactive mode implemented as ~450 lines of new code: `InteractiveState` and `PendingEntryMod` dataclasses, command parser, display functions, and menu handlers
- `modify_bios_data()` ported from GUI to CLI for per-entry density and module name modification
- ANSI color output with `_C` class and Windows VT100 enablement via `_enable_ansi_colors()`
- All Unicode box-drawing characters replaced with ASCII for Windows cp1252 console compatibility
- `SCREEN_PROFILES` dict architecture supports adding new screens with just a new dict entry (EDID, mfr_id, version_tag, name, description)

## [1.5.0] - 2025-02-16

### Added
- **Patch all SPD entries by default** -- covers Micron, Samsung, SK Hynix, and all other manufacturers present in firmware. Fixes issue where only the first entry (typically Micron) was patched.
- **GUI: Per-entry checkboxes** -- scrollable "SPD Entries to Modify" section shows each entry with manufacturer, module name, density, and memory type. All checked by default with "Select All" toggle.
- **Per-entry verification** -- both CLI and GUI now verify each patched entry individually with per-entry status output

### Changed
- CLI default behavior: patches all SPD entries (was first-only). `--all-entries` flag kept for backward compatibility.
- CLI `--entry N` can still be used to patch specific entries only
- GUI verification output shows per-entry results instead of just the first entry

## [1.4.0] - 2025-02-15

### Added
- **64GB memory support** -- new `--target 64` option for ROG Ally and Ally X (SPD values: byte6=0xF5, byte12=0x49)
- **LPDDR5X SPD detection** -- recognizes `23 11 15 0E` magic alongside LPDDR5 `23 11 13 0E`
- 64GB radio button in GUI (greyed out for Steam Deck, enabled for Ally/Ally X)

## [1.3.0] - 2025-02-14

### Added
- **ASUS ROG Ally support** -- auto-detected via PSPG at offset 0x80, MEMG at 0xC0
- **ASUS ROG Ally X support** -- auto-detected via PSPG at offset 0x80, MEMG at 0xC8
- **Device auto-detection** from firmware contents (`detect_device()`) -- no filename dependency
- `--device` CLI flag to force device type: `auto`, `steam_deck`, `rog_ally`, `rog_ally_x`
- GUI: Signing checkbox automatically disabled for ROG Ally/Ally X (uses SPI programmer, not h2offt)
- GUI: File dialog defaults to "All files" (ROG firmware uses version-number extensions like `.342`, `.312`)
- GUI: Clear Log and Copy Log buttons
- SteamOS venv setup instructions in CLI error messages and GUI warnings

### Changed
- File dialog default changed from "BIOS Files" to "All files" first
- Warning label updated for SteamOS cryptography venv requirement

## [1.2.0] - 2025-02-13

### Added
- **Built-in PE Authenticode signing** (`--sign` flag) -- modified firmware can now be flashed directly via h2offt without any external signing tools
- Pure Python signing engine using the `cryptography` library (RSA-2048 / SHA-256)
- Generates a fresh self-signed certificate per signing operation (CN=SD APCB Tool)
- Handles full Authenticode workflow: strip existing signature -> compute PE hash -> build PKCS#7 -> attach WIN_CERTIFICATE
- GUI: "Sign firmware for h2offt" checkbox (enabled by default)
- GUI: Auto-detects `cryptography` library availability and shows status
- GUI: PE vs raw SPI dump detection with appropriate signing behavior
- ~~Hardware-verified: h2offt on OLED Steam Deck accepts custom-signed firmware~~ (disproved -- h2offt requires a trusted certificate, not just structural correctness; see v1.6.1 notes)

### Changed
- CLI help text updated with signing examples and h2offt flash command
- GUI success dialog now shows appropriate flash instructions based on signing state
- Footer text simplified

### Technical Notes
- Signing adds ~1,456 bytes to the firmware file (WIN_CERTIFICATE with PKCS#7 blob)
- Layer 1 (_BIOSCER) signature from original firmware is preserved intact
- Layer 2 (PE Authenticode) is replaced with the new custom signature
- ~~h2offt validates signature structure but not certificate identity -- any self-signed cert works~~ (disproved -- h2offt appears to require a specific trusted certificate; DeckHD uses Insyde's QA Certificate)

## [1.1.0] - 2025-02-12

### Added
- OLED (F7G) firmware support -- validated on F7G0005 and F7G0112
- `--magic` flag for optional APCB magic byte modification (0x41->0x51)
- Magic byte modification is now opt-in (not applied by default)
- `--all-entries` and `--entry N` flags for targeting specific SPD entries
- Round-trip verification: original -> 32GB -> restore produces byte-identical output
- Flashing documentation in tool help text

### Changed
- Default behavior was first SPD entry only (changed to all entries in v1.5.0)
- Platform scope expanded: "Steam Deck APCB Memory Mod Tool (LCD & OLED)"

## [1.0.0] - 2025-02-11

### Added
- Initial release
- CLI tool (`sd_apcb_tool.py`) with analyze and modify commands
- GUI tool (`sd_apcb_gui.py`) with dark theme
- APCB block scanning with MEMG/TOKN classification
- LPDDR5 SPD entry parsing with module name and manufacturer detection
- Automatic APCB checksum recalculation and verification
- 16GB stock and 32GB upgrade memory configurations
- Support for both raw SPI dumps and .fd firmware files
- Known module database (Micron, Samsung)
- Post-modification output verification
