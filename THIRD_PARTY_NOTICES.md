# Third-party notices

SENTINEL-F is licensed under the **GNU General Public License v3.0 or later** (see `LICENSE`) with an attribution term under section 7 (see `NOTICE`).
The Windows builds (Setup and Portable) bundle the following components. Each keeps its own license;
the full license texts ship inside the respective package folders in `_internal\`.

| Component | License | Project |
|---|---|---|
| Python runtime | PSF License | https://www.python.org |
| PyQt6, PyQt6-WebEngine | GPL-3.0 | https://www.riverbankcomputing.com/software/pyqt/ |
| Qt 6, Qt WebEngine (Chromium) | LGPL-3.0 / GPL-3.0; Chromium: BSD-3-Clause and others | https://www.qt.io |
| Pillow | MIT-CMU (HPND) | https://python-pillow.org |
| NumPy | BSD-3-Clause | https://numpy.org |
| SciPy | BSD-3-Clause | https://scipy.org |
| piexif | MIT | https://github.com/hMatoba/Piexif |
| pikepdf | MPL-2.0 | https://github.com/pikepdf/pikepdf |
| qpdf (via pikepdf) | Apache-2.0 | https://github.com/qpdf/qpdf |
| pdf2image | MIT | https://github.com/Belval/pdf2image |
| pytesseract | Apache-2.0 | https://github.com/madmaze/pytesseract |
| python-docx, python-pptx | MIT | https://github.com/python-openxml |
| openpyxl | MIT | https://foss.heptapod.net/openpyxl/openpyxl |
| olefile, oletools | BSD-2-Clause | https://github.com/decalage2 |
| lxml | BSD-3-Clause | https://lxml.de |
| python-registry | Apache-2.0 | https://github.com/williballenthin/python-registry |
| LnkParse3 | MIT | https://github.com/Matmaus/LnkParse3 |
| pefile | MIT | https://github.com/erocarrera/pefile |
| pyelftools | Public domain (Unlicense) | https://github.com/eliben/pyelftools |
| yara-python, YARA | Apache-2.0 / BSD-3-Clause | https://github.com/VirusTotal/yara-python |
| py7zr | LGPL-2.1-or-later | https://github.com/miurahr/py7zr |
| extract-msg | GPL-3.0 | https://github.com/TeamMsgExtractor/msg-extractor |
| libpff-python (libpff) | LGPL-3.0-or-later | https://github.com/libyal/libpff |
| cryptography | Apache-2.0 / BSD-3-Clause | https://github.com/pyca/cryptography |
| CesiumJS (loaded from its CDN at runtime) | Apache-2.0 | https://cesium.com/platform/cesiumjs/ |

Map imagery and terrain on the 3-D globe come from Cesium ion and MapTiler under their own terms of
service and require your own free keys. Nothing from those services is bundled.

The night view uses the NASA Earth Observatory **Earth at Night** composite (Suomi NPP, 2012).
It is in the public domain and is bundled as `resources/earth_night.jpg`. At close range, detail
tiles come from NASA GIBS (VIIRS City Lights 2012), also public domain, loaded at runtime.

## Vendored source (not part of the builds)

`third_party/artex/` contains an unmodified copy of **ARTEX v0.7.1**
(commit `6479ed70f339057118e32b93df238850eed658b7`), licensed **AGPL-3.0**.

ARTEX is a separate program: a Go server with PostgreSQL and an LLM. SENTINEL-F
talks to it over HTTP. The code is not linked or imported, and the Setup and
Portable builds do not include it. The licence in `third_party/artex/LICENSE`
applies to that folder only; SENTINEL-F keeps its own GPL-3.0-or-later licence.

## Source code

The complete corresponding source code for every release is available at
https://github.com/dogenc/SENTINEL-F, tagged with the release version (`v<version>`).
