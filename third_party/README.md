# Third-party source

This folder holds third-party source code that is not part of the SENTINEL-F
program.

| Folder | Project | License | In the builds? |
|---|---|---|---|
| `artex/` | [ARTEX](https://github.com/BaaRai/ARTEX) v0.7.1 | AGPL-3.0 | No |

## `artex/`

An unmodified copy of the ARTEX v0.7.1 source. ARTEX is a separate service
(Go, PostgreSQL, LLM); SENTINEL-F connects to it over HTTP. The code is not
linked, imported or shipped in the Setup or Portable build. See
[`artex/VENDORED.md`](artex/VENDORED.md) for the origin, the commit and the
separation notes.

The AGPL-3.0 in `artex/LICENSE` applies to that folder. SENTINEL-F keeps its
own GPL-3.0-or-later licence with the attribution terms in `NOTICE`.
