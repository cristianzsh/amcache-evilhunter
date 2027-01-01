# AmCache-EvilHunter

`AmCache-EvilHunter` is a command-line tool to parse and analyze Windows `Amcache.hve` registry hives, identify evidence of execution, suspicious executables, and integrate VirusTotal/OpenTIP lookups for enhanced threat intelligence.

https://github.com/user-attachments/assets/e23fb99b-48ad-4260-b372-2f15e5320c74

## Features

* Parse offline `Amcache.hve` registry hives.
* Filter records by date range (`--start`, `--end`).
* Search records using keywords (`--search`).
* Identify known suspicious executables (`--find-suspicious`).
* Identify executables without a publisher (`--missing-publisher`).
* Kaspersky OpenTIP integration for hash lookups (`--opentip`, `--only-detections`).
* VirusTotal integration for hash lookups (`--vt`, `--only-detections`).
* Known-good filtering before any lookup, using CIRCL hashlookup (`--hashlookup`) and your own lists or a baseline hive (`--known-good`).
* Local lookup cache, rate limiting and quota handling (`--cache`, `--rpm`, `--max-lookups`).
* Export results to JSON Lines (`--json`) or CSV (`--csv`).

## Requirements

* Python 3.8 or higher
* [requests](https://pypi.org/project/requests/)
* [python-registry](https://pypi.org/project/python-registry/)
* [rich](https://pypi.org/project/rich/)

Install dependencies via `pip`:

```bash
pip3 install -r requirements.txt
```

## Installation

```bash
git clone https://github.com/cristianzsh/amcache-evilhunter.git
cd amcache-evilhunter
pip3 install -r requirements.txt
```

## Usage

```bash
python3 amcache-evilhunter.py -i path/to/Amcache.hve [OPTIONS]
```

### Options

| Flag                  | Description                                                                |
| --------------------- | -------------------------------------------------------------------------- |
| `-i`, `--input PATH`  | Path to `Amcache.hve` (required, except with `--clear-cache` alone)        |
| `--start YYYY-MM-DD`  | Only include records on or after this date                                 |
| `--end YYYY-MM-DD`    | Only include records on or before this date                                |
| `--search TERMS`      | Comma-separated, case-insensitive search terms                             |
| `--find-suspicious`   | Filter only records matching known suspicious patterns                     |
| `--missing-publisher` | Filter only records with missing Publisher                                 |
| `--exclude-os`        | Only include non-OS-component files                                        |
| `--opentip`           | Enable Kaspersky OpenTIP lookups (requires `OPENTIP_API_KEY` env variable) |
| `-v`, `--vt`          | Enable VirusTotal lookups (requires `VT_API_KEY` env variable)             |
| `--only-detections`   | Show/save only files with ≥1 detection (VirusTotal or OpenTIP)             |
| `--json PATH`         | Path to write JSON Lines output                                            |
| `--csv PATH`          | Path to write CSV output                                                   |
| `-V`, `--version`     | Show version information                                                   |

### Known-good filtering

| Flag                | Description                                                                                       |
| ------------------- | ------------------------------------------------------------------------------------------------- |
| `--hashlookup`      | Mark files known to CIRCL hashlookup (automatic with `--vt`/`--opentip`)                          |
| `--no-hashlookup`   | Do not send hashes to CIRCL hashlookup                                                            |
| `--known-good FILE` | Local known-good SHA-1 list (text/CSV/NSRL) or a baseline `Amcache.hve` from a clean machine. Repeatable |
| `--hide-known`      | Leave known-good files out of the table and exports                                               |

### Lookup control

| Flag                | Description                                                                 |
| ------------------- | --------------------------------------------------------------------------- |
| `--max-lookups N`   | Send at most N hashes to VirusTotal/OpenTIP, most suspicious first          |
| `--rpm N`           | Limit to N lookups per minute (4 for the public VirusTotal API)             |
| `--cache FILE`      | Lookup cache file                                                           |
| `--cache-ttl DAYS`  | Reuse cached answers for DAYS days (default: 7; "unknown hash" answers: 1)  |
| `--no-cache`        | Neither read nor write the lookup cache                                     |
| `--clear-cache`     | Delete every cached answer first; without `-i`, do only that and exit       |

## How lookups work

With `--vt` or `--opentip`, a hash is only sent to the threat intelligence service when it can tell you something new:

1. Each unique SHA-1 is looked up once, however many records share it.
2. Hashes in your `--known-good` files are skipped.
3. Hashes known to [CIRCL hashlookup](https://www.circl.lu/services/hashlookup/) are skipped, unless hashlookup itself lists the file as malicious.
4. Answers already in the local cache are reused.
5. The remaining hashes are queried, most suspicious first.

Known files are not removed: they stay in the output, marked in the `Known?` column, unless `--hide-known` is given.

> **Note:** with `--vt` or `--opentip`, the SHA-1 hashes are also sent to CIRCL hashlookup.

The cache only stores hashes and verdicts. It is kept in `~/.cache/amcache-evilhunter/lookups.sqlite` on Linux and in `%LOCALAPPDATA%\amcache-evilhunter\lookups.sqlite` on Windows.

## Examples

* **Parse and display all records**:

  ```bash
  python3 amcache-evilhunter.py -i Amcache.hve
  ```

* **Filter by date range and search for "notepad"**:

  ```bash
  python3 amcache-evilhunter.py -i Amcache.hve --start 2021-01-01 --end 2021-12-31 --search notepad
  ```

* **Identify suspicious executables and query VirusTotal**:

  ```bash
  python3 amcache-evilhunter.py -i Amcache.hve --find-suspicious -v
  ```

* **Export VirusTotal detections to JSON**:

  ```bash
  export VT_API_KEY=YOUR_API_KEY
  python3 amcache-evilhunter.py -i Amcache.hve -v --only-detections --json detections.json
  ```

* **Query VirusTotal with a public API key (4 requests per minute)**:

  ```bash
  python3 amcache-evilhunter.py -i Amcache.hve -v --rpm 4
  ```

* **Use a golden image as baseline and show only what is not known**:

  ```bash
  python3 amcache-evilhunter.py -i Amcache.hve --opentip --known-good golden/Amcache.hve --hide-known
  ```

* **Clear the lookup cache**:

  ```bash
  python3 amcache-evilhunter.py --clear-cache
  ```

## Environment variables

* `VT_API_KEY`: Your VirusTotal API key used for file hash lookups.
* `OPENTIP_API_KEY`: Your OpenTIP API key used for file hash lookups.

## Building executables

`build.sh` (Linux) and `build.bat` (Windows) generate a single self-contained binary in `dist/`. Each one creates a virtual environment in `build/`, installs the dependencies and runs PyInstaller.

```bash
chmod +x build.sh
./build.sh            # dist/amcache-evilhunter
./build.sh --static   # same, but not tied to the glibc of the build machine
```

```bat
build.bat             :: dist\amcache-evilhunter.exe
```

`build.bat` uses Python 3.12 and installs it with `winget` if it is missing.

## How to cite this work

`AmCache-EvilHunter` was presented at the XXVI Brazilian Symposium on Cybersecurity (SBSeg 2026).

```
@inproceedings{souza2026amcache,
  author = {Cristian Souza and Eduardo Chavarro and Daniel Batista},
  title = {AmCache-EvilHunter: Automating Evidence of Execution Extraction from the Amcache.hve Artifact},
  booktitle = {Anais Estendidos do XXVI Simpósio Brasileiro de Cibersegurança},
  location = {Armação dos Búzios/RJ},
  year = {2026},
  pages = {100--108},
  publisher = {SBC},
  address = {Porto Alegre, RS, Brasil},
  doi = {10.5753/sbseg_estendido.2026.33555},
  url = {https://sol.sbc.org.br/index.php/sbseg_estendido/article/view/44456}
}
```

## License

This project is licensed under the MIT License. See [LICENSE](LICENSE) for details.
