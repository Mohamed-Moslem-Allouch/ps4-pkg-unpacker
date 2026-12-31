<div align="center">

# 📦 PS4 PKG Unpacker — Zero-Temp Multi-Core PlayStation 4 `.pkg` Extractor

[![GitHub Stars](https://img.shields.io/github/stars/Mohamed-Moslem-Allouch/ps4-pkg-unpacker?style=for-the-badge&logo=github&color=gold)](https://github.com/Mohamed-Moslem-Allouch/ps4-pkg-unpacker/stargazers)
[![Python 3.10+](https://img.shields.io/badge/Python-3.10%2B-3776AB?style=for-the-badge&logo=python&logoColor=white)](https://www.python.org/)
[![Platform](https://img.shields.io/badge/Platform-Windows%20(Drag%20%26%20Drop)%20%7C%20CLI-0078D6?style=for-the-badge&logo=windows)]()
[![License: MIT](https://img.shields.io/badge/License-MIT-yellow?style=for-the-badge)](LICENSE)

**High-speed, zero-temp-disk PlayStation 4 `.pkg` unpacker with Windows Drag & Drop and CLI support — streams & decrypts Fake PKGs (fPKG) and Retail PSN PKG metadata in memory across all CPU cores.**

<p>
  <a href="#-features">Features</a>
  &nbsp;·&nbsp;
  <a href="#-quick-start--usage">Quick Start</a>
  &nbsp;·&nbsp;
  <a href="#-fpkg-vs-official-retail-pkg-support">fPKG vs Retail</a>
  &nbsp;·&nbsp;
  <a href="#-cryptographic--extraction-pipeline">How It Works</a>
  &nbsp;·&nbsp;
  <a href="#-faq">FAQ</a>
</p>

</div>

---

## ✨ Features

| Feature | Why It Matters |
| :--- | :--- |
| ⚡ **100% In-Memory Streaming (Zero Temp Disk)** | Streams outer PFS and nested `pfs_image.dat` directly from the `.pkg` without wasting 20–80 GB of scratch space on your `C:` drive. |
| 🚀 **Multi-Core Parallel Decompression** | Saturates all CPU cores/threads (e.g., 16 threads) for maximum PFSC/zlib extraction throughput. |
| 🖱️ **Zero-Setup Windows Drag & Drop** | Drag one or more `.pkg` files straight onto `Drag_Drop_Unpack_PKG.bat` — no complex CLI flags required. |
| 📊 **Real-Time Telemetry Progress Bar** | Live completion percentage, throughput (`MB/s`), processed vs. total GB, and remaining `ETA`. |
| 🔍 **Smart fPKG & Retail PKG Detection** | Automatically detects Fake PKGs (fPKG) vs. Official Sony Retail PKGs (PSN) and handles optional 32-char passcodes (`-p`). |
| 🔐 **SC Entry Decryption (`DK3`)** | Decrypts protected system files such as `nptitle.dat` and `npbind.dat`. |
| 🌍 **Full Unicode / Multilingual Support** | Safely displays Arabic, Japanese, Chinese, Cyrillic, and accented game titles without Windows terminal encoding crashes. |

---

## 🚀 Quick Start & Usage

### 1. Install Dependencies (One-Time Setup)
Requires **Python 3.10+** (`cryptography>=43.0.0`, `mkpfs>=1.1.0`):
- **Windows 1-Click:** Double-click **`install_requirements.bat`**
- **CLI:**
  ```bash
  pip install -r requirements.txt
  ```

### 2. Extract PS4 `.pkg` Files

#### Method A — Windows Drag & Drop (Easiest)
1. Select any PS4 `.pkg` file (or multiple `.pkg` files) in Windows Explorer.
2. Drag and drop onto **`Drag_Drop_Unpack_PKG.bat`**.
3. The unpacked directory is created automatically beside the `.pkg` file.

#### Method B — Command Line (CLI)

```bash
# Standard extraction
python unpack_ps4_pkg.py "C:\path\to\game.pkg"

# Retail / custom package with 32-character passcode
python unpack_ps4_pkg.py "C:\path\to\game.pkg" -p "0123456789ABCDEF0123456789ABCDEF"

# Custom output directory + dump raw PFS container
python unpack_ps4_pkg.py "game.pkg" -o "C:\ExtractedGame" --dump-pfs
```

| Flag | Description |
| :--- | :--- |
| `<pkg_path>` | Path to one or more PS4 `.pkg` files |
| `-p`, `--passcode` | Optional 32-character hexadecimal passcode for encrypted retail/custom PKGs |
| `-o`, `--output` | Custom output directory (defaults to a folder next to the `.pkg`) |
| `--dump-pfs` | Also save raw decrypted PFS image containers |

---

## 💡 fPKG vs. Official Retail PKG Support

| Package Type | Outer Metadata (`sce_sys/`, icons, trophies, `param.sfo`) | Inner Game Assets (`eboot.bin`, WADs, textures, audio) |
| :--- | :---: | :---: |
| **Fake PKG (fPKG / Homebrew Dump)** | ✅ 100% Extracted | ✅ **100% Decrypted & Extracted** |
| **Official Retail PKG (with 32-char Passcode)** | ✅ 100% Extracted | ✅ **100% Decrypted & Extracted** |
| **Official Retail PKG (No Passcode)** | ✅ All 49+ system files, DDS artwork, TRP trophies & changelogs | 🔒 Requires 32-char passcode or console SAMU dump |

---

## 📁 Extracted Output Structure

```text
Game_Title/
├── eboot.bin                # Decrypted game executable (SELF/ELF)
├── sce_discmap.plt          # Disc map layout
├── sce_discmap_patch.plt    # Patch map layout
├── EXEC/                    # Game assets, WADs, PSARCs, audio, textures
└── sce_sys/                 # Package metadata & artwork
    ├── param.sfo            # Title, Title ID, Version, Category
    ├── icon0.png / pic0.png / pic1.png
    └── changeinfo/          # Patch changelog XMLs
```

---

## 🛠️ Cryptographic & Extraction Pipeline

1. **PKG Header & Table Parsing:** Validates the `0x7F434E54` (`\x7FCNT`) magic header, entry table offset, entry counts, and Content ID.
2. **Outer System Extraction:** Unpacks `sce_sys/` files and parses `param.sfo` for game title & metadata.
3. **Key Derivation Chain:**
   - Decrypts `key1[3]` in Entry `0x10` (`ENTRY_KEYS`) via RSA PKCS#1 v1.5 (`PkgDerivedKey3Keyset`) → recovers `DK3`.
   - Hashes `Entry 0x20 Header + DK3` with SHA-256 → derives `ivKey`.
   - Decrypts Entry `0x20` (AES-128-CBC) + `FakeKeyset` RSA → recovers `EKPFS`.
   - Derives `tweakKey` and `dataKey` via HMAC-SHA256 (`seed` + index `1`).
4. **In-Memory PFS & PFSC Decompression:** Decrypts outer PFS sectors on the fly, streams nested `pfs_image.dat`, and parallel-decompresses zlib/PFSC streams across all CPU cores with resilient error handling for modded/patch PKGs.

---

## ❓ FAQ

<details>
<summary><strong>Can I use extracted files with shadPS4 or for game localization/modding?</strong></summary>

Yes! Extracted fPKG directories contain the full game tree (`eboot.bin`, `sce_sys/`, `EXEC/`, `.wad`/`.psarc` archives), ready for analysis, modding, translation, or inspection.

</details>

<details>
<summary><strong>Why does this tool use zero temporary disk space?</strong></summary>

Traditional PS4 PKG unpackers dump an uncompressed 20–80 GB `pfs_image.dat` to disk before extracting files. This tool streams and decrypts sectors directly in memory, cutting disk wear and space requirements in half.

</details>

---

## 🤝 Credits & License

- **Author:** [**Mohamed Moslem Allouch**](https://github.com/Mohamed-Moslem-Allouch)
- **Acknowledgements:** [shadPS4](https://github.com/shadps4-emu/shadPS4), [ps4-pkg-tools](https://github.com/xXJSONDeruloXx/ps4-pkg-tools), [flatz](https://github.com/flatz), and [PSBrew/MkPFS](https://github.com/PSBrew/MkPFS).
- **License:** [MIT License](LICENSE)
