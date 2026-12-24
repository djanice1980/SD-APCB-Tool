# APCB Memory Mod Tool

Automated BIOS modification tool for upgrading RAM on Steam Deck (LCD & OLED) and ASUS ROG Ally / Ally X handhelds.

Patches the APCB (AMD Platform Configuration Block) SPD entries in firmware to recognize upgraded LPDDR5/LPDDR5X memory modules (32GB or 64GB) after a hardware RAM swap. Also supports screen replacement patching for Steam Deck LCD (DeckHD and DeckSight).

## Features

- **Analyze** -- Scan any supported BIOS and display all APCB blocks, SPD entries, and memory configuration
- **Interactive CLI** -- DiskPart-style nested menus for per-entry SPD editing, module renaming, and screen patching
- **Batch Mode** -- One-command patching with `--target` for scripting and automation
- **Per-Entry Control** -- Select individual SPD entries to modify with custom capacity and module names
- **Screen Patching (experimental)** -- Set up the controller firmware for aftermarket screens (DeckHD 1200p, DeckSight OLED). Stock F7A0108 to F7A0133
- **Boot Logo (experimental)** -- Replace the Steam Deck's power-on logo with your own PNG
- **Power Limit (experimental)** -- Allow up to 50 W in the Steam Deck BIOS menu. The default stays at 15 W
- **Restore** -- Revert a modified BIOS back to stock configuration
- **Multi-device** -- Auto-detects Steam Deck, ROG Ally, and ROG Ally X from firmware contents
- **All Chip Brands** -- Patches all SPD entries by default (Micron, Samsung, SK Hynix, etc.)
- **DMI Backup & Restore** -- Export/import device identity (serial, UUID) for brick recovery
- **Cross-platform** -- Works on Windows, Linux, macOS, and Steam Deck itself
- **SPD Timing Editor** -- Per-entry editing of SPD timing bytes (tCK, tAA, tRCD, tRPab, tRPpb) with speed presets and raw hex fields
- **Firmware Signing (experimental)** -- PE Authenticode signing for Steam Deck `.fd` files (requires `cryptography` library). Flashing the result with h2offt is not confirmed to work, see [Firmware Signing](#firmware-signing-steam-deck)
- **GUI** -- Two-column layout with per-entry checkboxes, capacity dropdowns, SPD timing editor, screen patch selector, DMI tools, and dark theme

## Quick Start

### CLI -- Interactive Mode

The recommended way to use the CLI. Run `modify` without `--target` to enter the interactive editor:

```bash
python sd_apcb_tool.py modify my_bios.bin my_bios_mod.bin
```

This opens a DiskPart-style REPL where you can inspect entries, select which ones to modify, set densities, rename modules, configure screen patches, and apply all changes at once.

You can also run with no arguments at all -- the tool will prompt you for file paths:

```bash
python sd_apcb_tool.py
```


### CLI -- Batch Mode

For scripting or one-shot modifications, use `--target` to skip interactive mode:

```bash
# Analyze a BIOS file (auto-detects device)
python sd_apcb_tool.py analyze my_bios_dump.bin

# Steam Deck: Modify for 32GB
python sd_apcb_tool.py modify my_bios_dump.bin my_bios_32GB.bin --target 32

# Steam Deck: Modify for 32GB + DeckHD screen patch
python sd_apcb_tool.py modify my_bios_dump.bin my_bios_32GB.bin --target 32 --screen deckhd

# ROG Ally / Ally X: Modify for 32GB
python sd_apcb_tool.py modify my_ally_dump.bin my_ally_32GB.bin --target 32

# ROG Ally X: Modify for 64GB
python sd_apcb_tool.py modify my_ally_dump.bin my_ally_64GB.bin --target 64

# Steam Deck: Modify and sign a .fd (experimental, see Firmware Signing)
python sd_apcb_tool.py modify my_bios.fd my_bios_32GB.fd --target 32

# Steam Deck: Modify + sign with existing key pair
python sd_apcb_tool.py modify my_bios.fd my_bios_32GB.fd --target 32 --signing-key signing_key.pem

# Restore the stock memory settings
python sd_apcb_tool.py modify modified.bin stock.bin --target 16
```

### GUI

```bash
python sd_apcb_gui.py
```

Open your BIOS file, select your target memory size per entry via capacity dropdowns, optionally adjust SPD timing presets, optionally select a screen replacement from the dropdown, and click "Apply Modification".

## Interactive CLI Guide

The interactive mode uses nested menus inspired by Windows DiskPart. Type `HELP` or `?` at any prompt to see available commands.

### Main Menu

When you enter interactive mode, you'll see a summary of the loaded firmware:

```
  ========================================================================
    APCB Memory Configuration Tool v2.1.0 -- Interactive Mode
  ========================================================================

  Device:  Steam Deck (auto-detected)
  Input:   my_bios_dump.bin (16,777,216 bytes)
  Output:  my_bios_dump_modified.bin

  APCB Blocks: 6 total (2 MEMG, 4 TOKN)
  SPD Entries:  12 (12 LPDDR5)
  Current:     16GB/24GB (stock)

  Type HELP for available commands.

APCB [Steam Deck] >
```

Main menu commands:

| Command     | Description                                           |
|-------------|-------------------------------------------------------|
| `LIST`      | Show all SPD entries with current capacity and type    |
| `SPD`       | Enter the SPD entry editor submenu                     |
| `SCREEN`    | Enter the screen patch selector (Steam Deck LCD only)  |
| `MAGIC`     | Toggle APCB magic byte modification                    |
| `STATUS`    | Show all pending changes before applying               |
| `APPLY`     | Write all changes to the output file                   |
| `HELP` / `?`| Show available commands                               |
| `EXIT`      | Quit without writing                                   |

### SPD Submenu

Enter with `SPD` from the main menu. The prompt changes to show context:

```
APCB [Steam Deck] SPD >
```

After selecting an entry, it shows which one:

```
APCB [Steam Deck] SPD [Entry 3] >
```

SPD commands:

| Command                     | Description                                                |
|-----------------------------|------------------------------------------------------------|
| `LIST`                      | Show all entries with pending changes highlighted          |
| `SELECT <N>`               | Select entry N (1-based) for modification                   |
| `SELECT ALL`               | Mark all entries for modification                           |
| `SET DENSITY <16/32/64>`   | Set target capacity for the selected entry                  |
| `SET NAME <prefix> <rest>` | Set module name (e.g. `SET NAME MT6 2F1G32D4DR`)           |
| `RESTORE`                  | Put back ASUS's setting for every entry (ROG Ally only)      |
| `DESELECT`                 | Remove the selected entry from pending modifications        |
| `DESELECT ALL`             | Clear all pending modifications                             |
| `HELP` / `?`               | Show available commands and valid name prefixes             |
| `BACK`                     | Return to main menu                                         |

**Valid module name prefixes:**

| Prefix | Manufacturer          |
|--------|-----------------------|
| `MT6`  | Micron LPDDR5/5X      |
| `K3K`  | Samsung LPDDR5        |
| `K3L`  | Samsung LPDDR5X       |
| `H58`  | SK Hynix LPDDR5/5X    |
| `H9H`  | SK Hynix LPDDR5/5X    |
| `SEC`  | Samsung (alt)         |
| `SAM`  | Samsung (alt)         |

### Screen Submenu

Enter with `SCREEN` from the main menu (Steam Deck LCD only). The prompt changes:

```
APCB [Steam Deck] SCREEN >
```

Screen commands:

| Command          | Description                          |
|------------------|--------------------------------------|
| `LIST`           | Show available screen profiles       |
| `SELECT <key>`   | Select a screen profile              |
| `CLEAR`          | Remove screen patch selection        |
| `HELP` / `?`     | Show available commands              |
| `BACK`           | Return to main menu                  |

Available screen profiles:

| Key          | Screen             | Description                           |
|--------------|--------------------|---------------------------------------|
| `deckhd`     | DeckHD 1200p       | IPS LCD, 1200x1920 @ 60Hz (16:10)    |
| `decksight`  | DeckSight OLED     | AMOLED, 1080x1920 @ 60/80Hz (16:9)   |

### Example: Full Interactive Session

Here's a complete walkthrough modifying a Steam Deck BIOS for 32GB with a DeckHD screen patch:

```
$ python sd_apcb_tool.py modify my_bios_dump.bin my_bios_mod.bin

  [Welcome banner with device info...]

APCB [Steam Deck] > spd

  # | Type    | Module Name               | Capacity        | Pending
  --+---------|---------------------------+---------+--------
  1 | LPDDR5  | MT62F768M32D2DR-031W      | 16GB    |
  2 | LPDDR5  | K3LKCKC0BM                | 16GB    |
  ...

APCB [Steam Deck] SPD > select all
  All 12 entries marked for 32GB modification.

APCB [Steam Deck] SPD > list

  # | Type    | Module Name               | Capacity        | Pending
  --+---------|---------------------------+---------+--------
  1 | LPDDR5  | MT62F768M32D2DR-031W      | 16GB    | -> 32GB
  2 | LPDDR5  | K3LKCKC0BM                | 16GB    | -> 32GB
  ...

APCB [Steam Deck] SPD > select 1
  Selected entry 1: MT62F768M32D2DR-031W (LPDDR5, 16GB)

APCB [Steam Deck] SPD [Entry 1] > set name MT6 2F1G32D4DR-046WT
  Module name: MT62F1G32D4DR-046WT

APCB [Steam Deck] SPD [Entry 1] > back

APCB [Steam Deck] > screen

APCB [Steam Deck] SCREEN > list

  Available screen profiles:
    deckhd      DeckHD 1200p    IPS LCD, 1200x1920 @ 60Hz (16:10)
    decksight   DeckSight OLED  AMOLED, 1080x1920 @ 60/80Hz (16:9)

APCB [Steam Deck] SCREEN > select deckhd
  Selected: DeckHD 1200p

APCB [Steam Deck] SCREEN > back

APCB [Steam Deck] > status

  Pending SPD modifications:
    [1] MT62F1G32D4DR-046WT    16GB -> 32GB (name changed)
    [2] K3LKCKC0BM             16GB -> 32GB
    ...
  Screen patch: DeckHD 1200p

APCB [Steam Deck] > apply

  Ready to apply:
    12 SPD entry modification(s) (32GB)
    Screen: DeckHD 1200p
    Output: my_bios_mod.bin

  Proceed? [y/N]: y

  Applying DeckHD 1200p screen patch...
  Modifying 12 SPD entries...
  Writing output...
  Verifying...

  *** MODIFICATION SUCCESSFUL ***
  Output written to: my_bios_mod.bin
  Ready for SPI flash.
```

## Screen Replacement Patching

The tool can patch Steam Deck LCD firmware for a DeckHD or DeckSight screen. It needs a stock BIOS from F7A0108 to F7A0133. Older versions, and files whose controller firmware was already modified, are refused.

**Screen patches are experimental.** I don't have a Steam Deck with either screen to test on. Have an SPI programmer and a dump of your own chip before you flash one.

**Don't use screen patches made with version 2.0.2 or earlier.** They changed the embedded controller (EC) firmware without updating its checksum, and left out the panel startup commands. That could leave you with a black screen or a Steam Deck that doesn't start. Make the file again from the original BIOS.

### How It Works

1. **Controller firmware** -- Both copies of the EC firmware get the screen's EDID, link and timing settings, panel startup commands and a new checksum. On F7A0133 the result has to match the vendor's EC firmware exactly (DeckSight r04, or a published DeckHD build), or no file is written.
2. **Version tag** -- " DeckHD" or " DS" is added to the BIOS version, so you can identify a patched BIOS.

**F7A0133 is the best choice.** The other versions get the same settings, which I put where Valve's stock files have the matching data. DeckSight also released a build for F7A0131. For the versions before that, I have no vendor build to compare with.

The vendor's boot logo is not included, but you can [add your own](#boot-logo). DeckSight's own release also installs a brightness control service in SteamOS, which this tool does not provide. Get it from [DeckSight-Public](https://github.com/ShadeTechnik/DeckSight-Public).

### Supported Screens

| Screen        | Type   | Resolution       | Refresh    | Profile Key  |
|---------------|--------|------------------|------------|--------------|
| DeckHD 1200p  | IPS LCD | 1200x1920 (16:10)| 60Hz       | `deckhd`     |
| DeckSight     | AMOLED  | 1080x1920 (16:9) | 60/80Hz    | `decksight`  |

### CLI Usage

**Interactive mode** (recommended):

```bash
python sd_apcb_tool.py modify my_bios.bin my_bios_mod.bin
# Then: SCREEN > SELECT deckhd > BACK > APPLY
```

**Batch mode:**

```bash
# DeckHD screen patch + 32GB
python sd_apcb_tool.py modify my_bios.bin my_bios_mod.bin --target 32 --screen deckhd

# DeckSight screen patch + 32GB
python sd_apcb_tool.py modify my_bios.bin my_bios_mod.bin --target 32 --screen decksight

# Shortcut: --deckhd is an alias for --screen deckhd
python sd_apcb_tool.py modify my_bios.bin my_bios_mod.bin --target 32 --deckhd
```

### GUI Usage

1. Open a Steam Deck LCD BIOS file
2. The "Screen Replacement" dropdown becomes available (greyed out for non-Steam Deck devices)
3. Select "DeckHD 1200p" or "DeckSight OLED" from the dropdown (or "None" for no screen patch)
4. Configure memory settings as usual
5. Click "Apply Modification"

## Boot Logo

You can replace the logo shown at power-on, on Steam Deck LCD and OLED. **This is experimental.** The files check out, but I have not flashed one.

```bash
python sd_apcb_tool.py modify my_bios.bin my_bios_mod.bin --target 32 --logo my_logo.png
```

In interactive mode, type `LOGO my_logo.png`. In the GUI, use "Choose PNG..." next to "Boot logo". A preview shows the logo on the whole screen, scaled down to fit the window. The logo itself is not resized. The preview centers it, but I have not confirmed the exact position on a Deck.

| Rule | Limit |
|------|-------|
| Format | PNG, 24-bit or 32-bit color, not interlaced |
| Size on the stock screen | Up to 1280x800 (Valve's logo is 1280x720) |
| Size with `--screen decksight` | Up to 1920x1080 |
| Size with `--screen deckhd` | Up to 1920x1200 |
| File size | Up to 71,735 bytes, after the tool recompresses it |

The image is landscape, the way you hold the Deck. Use a simple logo on a plain background, because a photo will be over the file size limit. These limits come from Valve's and DeckSight's own logos, so they are what is known to work, not the most the BIOS could hold.

This is not the SteamOS startup video. SteamOS plays that later, and you can change it without touching the BIOS.

## Power Limit

The Steam Deck BIOS lets you set the Fast and Slow PPT power limits between 10 W and 15 W, under Power Control > Manual. This option raises the maximum to 50 W on Steam Deck LCD and OLED. **The default stays at 15 W**, so nothing changes until you pick a higher value in the BIOS. **It is experimental**, and I have not flashed it.

```bash
python sd_apcb_tool.py modify my_bios.bin my_bios_mod.bin --target 32 --raise-power-limit
```

In interactive mode, type `POWER`. In the GUI, tick "Allow power limits up to 50 W".

Before you use it:

- **More power means more heat and less battery life.** Go up in small steps. 50 W is the highest value you can type, not a recommended one.
- **The sustained limit is separate.** AMD's sustained limit also defaults to 15 W, and it is only in the hidden AMD CBS menu. This option does not change it, so long loads may still settle at 15 W.
- **SteamOS has its own power limit**, which can override the BIOS. The standard Linux driver accepts at most 29 W for Slow PPT and 30 W for Fast PPT, so tools in SteamOS may not be able to go higher.
- **You can check which limits are active.** In SteamOS, run `cat /sys/class/hwmon/hwmon*/power1_cap` for Slow PPT and `cat /sys/class/hwmon/hwmon*/power2_cap` for Fast PPT. 15000000 means 15 W.

Some BIOS files with unlocked menus set the default to 50 W as well. Using this option on one of them puts the default back to 15 W.

## DMI Backup & Restore

When a Steam Deck is bricked and recovered with a clean BIOS image via SPI programmer, the device-specific identity data (serial number, board info, calibration data) is lost. This tool automates the recovery process -- export DMI from your dump, import it into a clean firmware, and flash.

### Unbricking Your Device

```bash
# Step 1: Export DMI from your SPI flash dump (works on bricked or working dumps)
python sd_apcb_tool.py dmi-export my_spi_dump.bin my_dmi_backup.json

# Step 2: Import DMI into a clean raw SPI image (.bin, never a .fd)
python sd_apcb_tool.py dmi-import clean_spi_image.bin restored.bin my_dmi_backup.json

# Step 3: Flash the restored firmware via SPI programmer (use a 1.8 V adapter, see Flashing)
flashrom -p ch341a_spi -w restored.bin
```

**Do not use a `.fd` file here.** A `.fd` is a firmware update package, not a raw image of the chip. Renaming it to `.bin` does not convert it, and writing it with an SPI programmer bricks the device. The tool refuses `.fd` files for DMI import. A raw image is the same size as the flash chip (16MB on the Steam Deck) and comes from reading a chip with a programmer.

### Preventive Backup (Before You Need It)

If your device is still working, back up your DMI data now:

```bash
# Dump your SPI flash (16MB). Use a 1.8 V adapter, see Flashing
flashrom -p ch341a_spi -r my_backup.bin

# Export DMI to a JSON file -- store this safely!
python sd_apcb_tool.py dmi-export my_backup.bin my_dmi_backup.json
```

**Without a programmer:** Valve's own flash tool on the Steam Deck can save the current BIOS to a file. In Desktop Mode, open Konsole and run:

```bash
cd /usr/share/jupiter_bios_updater
sudo ./h2offt /home/deck/bios_backup.fd -O
```

I have not tested this, so check the result before you rely on it. The file should be exactly 16,777,216 bytes, and `dmi-export` should find your DMI data in it. If both are true, it is a raw image of the chip, even though the name ends in `.fd`, and this tool treats it as one.

**Don't share a dump of your chip.** It contains your serial number.

### USB Recovery (Steam Deck)

The Steam Deck BIOS has a recovery mode that can install a stock BIOS from a USB stick, without a programmer. I have not tested it, and it does not work for every brick. The user in [issue #48](https://github.com/djanice1980/SD-APCB-Tool/issues/48) still needed a programmer.

1. Get the stock `.fd` for your model: `F7A...` for LCD, `F7G...` for OLED. SteamOS has them in `/usr/share/jupiter_bios`. You can also download the newest `jupiter-hw-support-...pkg.tar.zst` from [Valve's package server](https://steamdeck-packages.steamos.cloud/archlinux-mirror/jupiter-main/os/x86_64/), open it with [7-Zip](https://www.7-zip.org/) and look in `usr/share/jupiter_bios`. Don't use the one with `T20` in its name.
2. Copy it to a USB stick formatted as FAT32, and give it the name that the BIOS on your Steam Deck looks for:

   | BIOS on the Steam Deck | File name |
   |------------------------|-----------|
   | LCD, F7A0102 to F7A0116 | `Chachani.fd` |
   | LCD, F7A0119 to F7A0133 | `F7ARecovery.fd` |
   | OLED, F7G0107 to F7G0114 | `F7GRecovery.fd` |

   If you don't know the version of an LCD model, copy the file twice, once under each name.
3. Turn the Steam Deck off, then connect the USB stick and the charger through a dock or hub.
4. Hold Volume Down and the "..." button, press Power once, and keep holding the two buttons for a few seconds.
5. Follow the recovery menu, and don't disconnect anything until it is done.

The names come from Valve's BIOS files. The steps come from [Stanto's guide](https://www.stanto.com/games/unlocking-the-steam-deck-bios-for-under-voltage-and-over-clocking/). This installs a stock BIOS, so your memory and screen changes are gone afterward.

### GUI Usage

**Export:** Open your SPI flash dump → click **"Export DMI"** → save the JSON file safely

**Import:** Open the target raw SPI image (`.bin`) → click **"Import DMI"** → select the JSON → save the output

### What Gets Restored

- **System serial number** -- needed for Steam/Valve account association
- **Board serial number** -- hardware identifier
- **OEM calibration strings** -- display and joystick calibration data

### What Rebuilds Automatically

UEFI settings (boot order, Secure Boot state, etc.) are stored in NVRAM, which recreates with defaults on first boot. Wi-Fi and Bluetooth re-pair on first connection. You don't need to worry about these.

### Supported Target Files

| File Type | Export From | Import Into |
|-----------|-----------|-------------|
| Raw SPI dump (`.bin`, 16MB) | ✅ | ✅ |
| Firmware update (`.fd`) | ❌ (no DMI data) | ❌ (not a raw image) |

## Requirements

- **Python 3.8+** (standard library only for basic usage)
- **`cryptography`** (optional, required for firmware signing: `pip install cryptography`)

### SteamOS Setup (Steam Deck)

SteamOS is Arch-based with a read-only filesystem. Switch to Desktop Mode and open Konsole (Terminal):

```bash
# Run the tool directly -- no venv or pip install needed
python sd_apcb_tool.py modify <input> <output> --target 32

# or
python sd_apcb_gui.py
```

### Windows

No special setup required. Run from PowerShell or Command Prompt:

```powershell
python sd_apcb_tool.py modify my_bios.bin my_bios_mod.bin
```


## How It Works

### What It Modifies

The tool patches two bytes in each SPD (Serial Presence Detect) entry of every APCB MEMG block:

| Byte | Offset | 16GB (stock) | 32GB | 64GB | Purpose |
|------|--------|-------------|------|------|---------|
| byte[6] | SPD+6 | `0x95` | `0xB5` | `0xF5` | Package type (SPD_BYTE_PKG_TYPE) |
| byte[12] | SPD+12 | `0x02` | `0x0A` | `0x49` | Configuration |

The GUI also supports editing five SPD timing bytes per entry:

| Byte | Offset | Purpose |
|------|--------|---------|
| byte[18] | SPD+18 | tCKmin (min clock cycle time) |
| byte[24] | SPD+24 | tAAmin (min CAS latency) |
| byte[26] | SPD+26 | tRCDmin (min RAS-to-CAS delay) |
| byte[27] | SPD+27 | tRPABmin (min row precharge, all banks) |
| byte[28] | SPD+28 | tRPPBmin (min row precharge, per bank) |

**Important: SPD timing bytes describe chip capabilities, not actual speed.** The SPD data in the APCB tells the firmware what timing values the memory chip *supports* (minimums). The actual memory speed and frequency are controlled separately by AMD CBS/PBS settings -- UEFI runtime variables that can be configured through tools like [Smokeless_UMAF](https://github.com/DavidS95/Smokeless_UMAF). For example, all Steam Deck firmware ships with identical tCK=0x03 in the SPD despite LCD running at 5500 MT/s and OLED at 6400 MT/s. Editing SPD timing bytes is useful for describing your replacement RAM's capabilities to the firmware, but it will not change the speed your memory actually runs at.

All SPD entries are patched by default, covering every memory manufacturer (Micron, Samsung, SK Hynix, etc.). Both the CLI (interactive and batch) and GUI provide per-entry control if you want to be selective.

After patching, the APCB block checksum is recalculated to maintain validity.

Firmware typically contains two identical APCB MEMG blocks (primary + backup). Both are patched.

### h2offt signing

Steam Deck firmware files (`.fd`) are PE executables with Authenticode signatures. Changing the file breaks the original signature. The tool can sign it again with a self-signed certificate, but the Steam Deck does not accept that certificate on its own. See [Firmware Signing](#firmware-signing-steam-deck).

## Flashing

### Steam Deck -- stop SteamOS from replacing the BIOS

**Do this before you flash.** SteamOS checks the BIOS version at every boot. On a Steam Deck LCD with F7A0102 to F7A0131, it automatically installs Valve's stock F7A0133, and your changes are gone. F7A0133 and OLED versions from F7G0100 are not replaced automatically, but Steam can still offer an update when Valve has a newer one.

To block BIOS updates, switch to Desktop Mode, open Konsole and create this file. If you have never set a password, run `passwd` first.

```bash
sudo steamos-readonly disable
sudo mkdir -p /foxnet/bios
sudo touch /foxnet/bios/INHIBIT
sudo steamos-readonly enable
```

A SteamOS update may remove the file. Check with `ls /foxnet/bios/INHIBIT` after each one, and create it again if it is missing. To allow BIOS updates again, delete it with `sudo rm /foxnet/bios/INHIBIT`, between the same two `steamos-readonly` commands.

I read this from Valve's update script (`/usr/bin/jupiter-biosupdate`, package 20260930.1) and have not tested it on a Steam Deck. Valve can change it.

### Steam Deck -- SPI programmer (CH341A)

**Use a 1.8 V adapter.** The Steam Deck's BIOS chip is a Winbond W25Q128JW, which runs at 1.65 to 1.95 V. CH341A programmers usually run at 3.3 V, and some put almost 5 V on the data lines. That can damage the chip. You need the programmer, a SOIC8 clip and a 1.8 V adapter that goes between them. They are often sold as a set.

For raw `.bin` SPI dumps, use an SPI programmer. Never write a `.fd` file to the chip, even if it has been renamed to `.bin`:

```bash
# Modify the BIOS
python sd_apcb_tool.py modify dump.bin dump_32gb.bin --target 32

# Flash with your SPI programmer tool (e.g., flashrom)
flashrom -p ch341a_spi -w dump_32gb.bin
```

### Steam Deck -- h2offt (signed .fd, experimental)

Not confirmed to work. See [Firmware Signing](#firmware-signing-steam-deck) before trying it. A `.fd` input must be saved as `.fd`, because the tool does not convert it to a raw SPI image.

### ROG Ally / Ally X -- SPI programmer

ROG Ally devices require an SPI programmer (CH341A + SOIC8 clip) to flash modified firmware. Signing is not supported for ROG Ally devices.

**Check the chip's voltage first.** Read the part number on your Ally's BIOS chip and look it up in the datasheet. If it is a 1.8 V chip, you need a 1.8 V adapter, as on the Steam Deck.

**Start from a dump of your own chip.** It holds your device's serial number, which a BIOS download from ASUS does not have.

You can also open an ASUS download, such as `RC71LAS.342`. It starts with a 2,048-byte update header that must not be written to the chip, so the tool leaves it out and saves a raw 32 MB chip image.

**Don't flash an Ally file that version 2.0.2 or earlier made from an ASUS download.** Those files still have the header, and an Ally flashed with one will not start. Such a file is 33,556,480 bytes. A correct one is 33,554,432 bytes. To repair it, open it with this version and save it again.

**Going back to stock:** ASUS does not use the same setting for every chip. On an Ally, `--target 16` (or `RESTORE` in the interactive SPD menu, or "ASUS Restore" in the GUI) puts back ASUS's own setting for each one. If the tool does not know a chip, it stops without writing a file. Chip names and timings are not changed. To undo everything, flash your original dump.

## Firmware Signing (Steam Deck)

**Signing is experimental, and flashing the signed `.fd` with h2offt is not confirmed to work. Use an SPI programmer to flash modified firmware.**

Versions up to 2.0.2 wrote wrong inner signatures. Don't flash a `.fd` signed with one of them. Make it again from the original file.

The tool can sign a modified `.fd` with a self-signed certificate. That is only one part of what the Steam Deck checks. In testing, the signed file passed h2offt's own check but failed the UEFI check on reboot, so the update was not applied. That was with an older version, before the inner signatures were fixed.

### What a signed flash needs

The approach is based on CVE-2025-4275 (Hydroph0bia) and only applies to firmware that has not been patched against it (Insyde INSYDE-SA-2025002). All of these have to be in place, using the same certificate:

1. The firmware `.fd` signed with the custom certificate
2. The certificate in the `SecureFlashCertData` NVRAM variable
3. The `SecureFlashSetupMode` NVRAM variable set to 1
4. `isflash.bin` on the EFI partition re-signed with the custom certificate

`sd_apcb_tool.py` and the GUI do the first one. `secureflash_resign.py` does the other three on the Steam Deck.

**The full process has not been tested on hardware.** A failed flash can brick the device. Do not try it without an SPI programmer and a dump of your own chip to recover with.

The steps it was written for:

1. Create a signed `.fd` on a computer, as described below.
2. Copy the `.fd`, `signing_key.pem`, `signing_cert.der` and `secureflash_resign.py` to one folder on the Steam Deck. The Steam Deck also needs the `cryptography` library.
3. Stage the update with `sudo /usr/share/jupiter_bios_updater/h2offt F7G0112_32GB.fd -all`. If h2offt reboots by itself, the next step cannot run and the update should be rejected.
4. Before rebooting, run `sudo python3 secureflash_resign.py --key signing_key.pem`. If any part fails, it undoes its changes and stops.
5. Reboot.

To remove the NVRAM variables afterward, run `sudo python3 secureflash_resign.py --revert`.

A user in [issue #48](https://github.com/djanice1980/SD-APCB-Tool/issues/48) reported success on an LCD model with BIOS 121 by using other tools for the signing and packaging. I have not verified that method.

### Creating a signed .fd

Install the `cryptography` library (`pip install cryptography`), then save the output as `.fd`:

```bash
python sd_apcb_tool.py modify F7G0112_sign.fd F7G0112_32GB.fd --target 32
```

This writes four files:
- `F7G0112_32GB.fd` -- modified and signed firmware
- `signing_key.pem` -- RSA-2048 private key (keep this private)
- `signing_cert.der` -- the certificate, needed by `secureflash_resign.py`
- `signing_cert.esl` -- the same certificate in EFI_SIGNATURE_LIST format

If `signing_key.pem` already exists in the output directory, the tool asks whether to reuse it. You can also pass a key with `--signing-key`. A reused key keeps its certificate as long as `signing_cert.der` or `signing_cert.esl` is in the key's folder or the output folder.

If the `cryptography` library is missing, the tool prints a warning and saves the `.fd` unsigned.

## Supported Devices & Firmware

| Device | Firmware | RAM Targets | Screen Patches | Flash Method | Status |
|--------|----------|-------------|----------------|--------------|--------|
| Steam Deck LCD | F7A0110, F7A0113, F7A0131 | 16/32GB | F7A0108 to F7A0133: DeckHD, DeckSight (experimental, untested) | SPI programmer | Memory tested |
| Steam Deck OLED | F7G0005, F7G0112 | 16/32GB | -- | SPI programmer | Tested |
| ROG Ally | RC71L series | 16/32/64GB | -- | SPI programmer | Tested |
| ROG Ally X | RC72LA series | 16/32/64GB | -- | SPI programmer | Tested |

Should work on any firmware using the standard APCB/MEMG structure with LPDDR5/LPDDR5X SPD entries. Device type is auto-detected from firmware contents.

## Supported Memory Modules

The mod has been confirmed working with:

- **Micron MT62F2G64D8AJ-023 WT:B** -- 16GB/pkg LPDDR5X, 8-die (Steam Deck OLED)
- **Samsung K3LKCKC0BM** -- 8GB/pkg LPDDR5X (Steam Deck LCD)

Any LPDDR5/LPDDR5X module with the appropriate capacity should work with these SPD values.

## CLI Reference

### Commands

```
usage: sd_apcb_tool.py {analyze,modify,dmi-export,dmi-import} ...

Commands:
  analyze              Scan BIOS and display APCB/SPD information
  modify               Patch BIOS for target memory configuration
  dmi-export           Export DMI/SMBIOS data to JSON file (brick recovery)
  dmi-import           Import DMI/SMBIOS data from JSON into firmware
  (no command)         Prompt for file paths and enter interactive mode
```

### Analyze Options

```
  bios_file            BIOS file to analyze
  --device TYPE        Force device type: auto, steam_deck, rog_ally, rog_ally_x
```

### Modify Options

```
  bios_in              Input BIOS file
  bios_out             Output BIOS file (must be different from input)
  --target {16,32,64}  Target memory size in GB (omit for interactive mode).
                       On the ROG Ally, 16 restores ASUS's setting for each chip
  --screen PROFILE     Apply screen replacement patch: deckhd, decksight (stock Steam Deck LCD BIOS)
  --raise-power-limit  Allow Fast and Slow PPT up to 50 W, default stays 15 W (Steam Deck only)
  --logo PNG           Replace the boot logo with a PNG file (Steam Deck only)
  --deckhd             Shortcut for --screen deckhd
  --device TYPE        Force device type: auto, steam_deck, rog_ally, rog_ally_x
  --magic              Modify APCB magic byte (cosmetic, not required)
  --all-entries        Modify all SPD entries (this is now the default)
  --entry N            Modify only specific entry index (0-based, repeatable)
  --sign               Sign the output firmware (auto-enabled for .fd output)
  --signing-key PEM    Path to RSA private key PEM file (generates fresh key if omitted)
```

### DMI Export Options

```
  bios_file            BIOS/firmware file to read DMI from
  output_json          Output JSON file for DMI data
  --device TYPE        Force device type: auto, steam_deck, rog_ally, rog_ally_x
```

### DMI Import Options

```
  bios_in              Input raw SPI image (.bin, not a .fd)
  bios_out             Output BIOS file with DMI data restored
  dmi_json             DMI JSON file (from dmi-export)
  --device TYPE        Force device type: auto, steam_deck, rog_ally, rog_ally_x
```

### Behavior

- **With `--target`**: Batch mode. Patches all entries (or those specified by `--entry`) and writes output immediately.
- **Without `--target`**: Interactive mode. Opens the DiskPart-style REPL for per-entry control.
- **With no subcommand**: Prompts for input/output file paths, then enters interactive mode.

## GUI Reference

The GUI (`sd_apcb_gui.py`) provides the same capabilities as the CLI with a graphical interface:

- **File Selection** -- Browse for input BIOS file, auto-generates output filename
- **Device Detection** -- Auto-detects device type and displays it
- **Memory Target** -- Radio buttons for 16GB/32GB/64GB (device-appropriate options enabled)
- **SPD Entry List** -- Scrollable list with per-entry checkboxes, capacity dropdowns, editable module names, and SPD timing fields
- **SPD Timing Editor** -- Global "SPD Timings" dropdown with speed presets (8000/5333/4000/3200 MT/s) plus per-entry raw hex fields for tCK, tAA, tRCD, tRPab, tRPpb. Dropdown and hex fields stay in sync bidirectionally. Note: these describe the chip's timing capabilities -- actual memory speed is set via CBS/PBS UEFI settings
- **Screen Replacement** -- Dropdown selector: None, DeckHD 1200p, DeckSight OLED (enabled for Steam Deck LCD only)
- **DMI Export/Import** -- Backup and restore device identity (serial, UUID) for brick recovery
- **Select All** -- Toggle all SPD entry checkboxes on/off
- **Two-Column Layout** -- Settings on the left, log output on the right (resizable divider)
- **Log Output** -- Scrollable log with Clear and Copy buttons

## Project Structure

```
sd_apcb_tool.py                 -- CLI tool (analysis, modification, signing, interactive editor)
sd_apcb_gui.py                  -- GUI application (same engine, graphical interface)
secureflash_resign.py           -- isflash.bin re-signing and NVRAM setup, runs on Steam Deck (experimental)
README.md                       -- This file
CHANGELOG.md                    -- Version history
```

## Technical Details

### APCB Structure

The AMD Platform Configuration Block (APCB) contains memory training parameters stored in the BIOS. Each APCB block has:

- 32-byte header with magic (`APCB`), sizes, and checksum
- Content type marker: `MEMG` for memory (Steam Deck at offset 0x80; ROG Ally at 0xC0; Ally X at 0xC8), `TOKN` for tokens
- For MEMG blocks: multiple SPD entries each starting with magic `23 11 13 0E` (LPDDR5) or `23 11 15 0E` (LPDDR5X)

### SPD Timing vs Actual Speed

AMD platforms control memory speed at two independent layers:

1. **APCB/SPD layer** (what this tool modifies) -- The SPD timing bytes embedded in firmware describe the memory chip's timing *capabilities*: minimum clock cycle (tCK), CAS latency (tAA), etc. These are static values baked into the BIOS image. They tell the firmware what the chip can handle, not what speed to run at.

2. **CBS/PBS layer** (not modified by this tool) -- The actual memory frequency is set by AMD CBS (Common BIOS Settings) and PBS (Promontory BIOS Settings) variables stored in UEFI NVRAM. These are runtime settings accessible through hidden BIOS menus (e.g. via [Smokeless_UMAF](https://github.com/DavidS95/Smokeless_UMAF)) under AMD CBS > UMC Common Options > DDR Options.

This is why all Steam Deck firmware ships with identical SPD timing bytes (tCK=0x03, i.e. 5333 MT/s) despite LCD running at 5500 MT/s and OLED at 6400 MT/s -- the actual speed is set by CBS/PBS, not by the SPD data. The standard LPDDR5 speeds (5500, 6400 MT/s) cannot even be represented as integer MTB (Medium Time Base) values in the SPD byte format.

### Screen Patch Architecture

The panel settings are in the embedded controller (EC) firmware. The 16 MB BIOS image holds two copies of it, at `0x00000` and `0x40000`. Offsets below are relative to each copy.

| Offset | Contents |
|--------|----------|
| `0x068E5` | EDID |
| `0x06965` | DisplayPort link settings |
| `0x069AF` | Panel timing |
| `0x06E55` | Panel startup commands (5-byte records) |
| `0x07DCF` | EDID with HDR data (DeckSight only) |
| `0x0F2D2` | Display type (this address is for F7A0133, it moves between versions) |
| `0x1F7FE` | Checksum: big-endian 16-bit sum of the bytes from `0x02000` to `0x1F7FD` |

The tag goes into the empty space after the version in the two `$BVDT$` blocks.

### Boot Logo and Compressed Volume

The logo is a PNG in file `F0DA323C-43A4-48DB-AEFE-CB314F7F5F6E`, inside an LZMA-compressed UEFI volume. LCD images hold two copies of the volume (`0x314000` and `0xB14000`), OLED update files hold one (`0x378000`). The tool replaces the PNG, checks that every other file in the volume is unchanged, and compresses it again. If the logo needs more room, the volume grows in 4 KB steps so that the other files keep their alignment.

### Hidden BIOS Menus (not changed by this tool)

The same volume holds setup menus that Valve hides. All the Steam Deck versions I checked have them: F7A0102 to F7A0133, and F7G0107 to F7G0114.

| Menu | What it holds | How it is hidden |
|------|---------------|------------------|
| Administer Secure Boot | Turn Secure Boot on or off, enroll or delete PK, KEK, DB and DBX keys | A front page entry that is always suppressed |
| AMD PBS | Board options: PCIe, GPU, Thunderbolt, voltages | A flag next to the menu's ID in the form browser |
| AMD CBS | CPU, memory timing, GPU, power and USB options | Same as AMD PBS |

**Newer versions have a smaller AMD CBS menu.** Valve removed the voltage offset (undervolt), forced clock, power throttler and memory debug options from it. They are there up to F7A0116 and gone from F7A0119 on, and in OLED versions from F7G0107 on. Unlocking the menu on those versions does not bring them back. They have their own undervolt settings in the normal BIOS menu instead, up to -50 mV. I don't have F7A0117 or F7A0118 to check.

Many of these options are for AMD's reference boards and do nothing useful on a Steam Deck. Some of them, such as memory timing and voltage, can stop it from starting.

The GUI shows these warnings under "BIOS Menu Warnings".

### Power Limit Settings

The Fast and Slow PPT questions are in `SetupUtility`, in the same volume. Each has a maximum and a default of 15000 mW. The tool sets the maximum to 50000, keeps the default at 15000, and updates the help text to match. Nothing after the menu caps the value: `SetupUtility` copies it to AMD's own settings, and the power driver reads it from there. The driver's sustained limit is a separate value, with its own default of 15000 mW.

## Safety

- The tool never modifies the input file -- always writes to a separate output
- All SPD entries patched by default for broad chip compatibility
- All APCB checksums are recalculated and verified after modification
- The output file is re-scanned to confirm correct byte values per entry
- The stock memory settings can be restored with `--target 16`. To undo every change, flash your original dump
- Interactive mode requires explicit `APPLY` + confirmation before any file is written

## License

MIT License. See [LICENSE](LICENSE) for details.

## Disclaimer

This tool modifies BIOS firmware. Incorrect use can brick your device. Always:

1. **Back up your original BIOS** before any modification
2. **Verify the output** using the analyze command before flashing
3. **Have a recovery plan** (an SPI programmer with the right voltage; [USB recovery](#usb-recovery-steam-deck) does not work for every brick)
4. This tool is provided as-is with no warranty

## Acknowledgments

- The Steam Deck modding community for documenting the 32GB RAM upgrade process
- DeckHD for their open-source BiosMaker and firmware analysis reference
- DeckSight for the AMOLED screen replacement
- [OpenDeckSight](https://github.com/Weldawadyathink/OpenDeckSight) for documenting the DeckSight controller changes and the `.fd` layout
- [Stanto](https://www.stanto.com/games/unlocking-the-steam-deck-bios-for-under-voltage-and-over-clocking/) for the Steam Deck BIOS guide that covers backups, recovery and blocking BIOS updates
- InsydeH2O documentation for the APCB architecture details
