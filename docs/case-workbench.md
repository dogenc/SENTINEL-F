# Case workbench

Open **Case Workbench** in Operations or press **Ctrl+K** to find any view or analysis tab.

1. Choose a case. The initial view covers every case and unassigned analyses. Manage assignments in History.
2. Filter by risk or search for a literal substring of a filename, digest, headline or IOC. SQLite case folding is ASCII-only. Counters cover the filtered set, including pages beyond the first 100 rows.
3. Double-click a shared IOC to filter by its exact type and value. The table shows up to 50 indicators shared by distinct valid SHA-256 digests. A common service can create a match between unrelated files.
4. Select an analysis to inspect its timeline, ATT&CK mapping or stored report. A history preview uses only stored text. Original bytes require opening a file again.
5. **AI brief** prepares numbered evidence for Detective. Up to 12 other distinct hashes in the selected case contribute their latest names, verdicts, scores and headlines, even if hidden by search filters. Unassigned records receive no siblings. Review the evidence before requesting model output. File tools are disabled for history.
6. **ARTEX match** compares the complete digest locally against text fields of currently displayed findings, including nested fields up to depth eight. It opens the first match. A reference in text does not prove attribution. Opening ARTEX can refresh an existing session.
7. **Ghidra** opens the existing bridge in report-only mode for history. No sample is copied from a recorded path.

Case filters organize local records. They provide no authorization boundary. This view does not implement multi-user access control, immutable audit logs or evidence acquisition.

## Case journal and export

Select an assigned analysis and open **Case journal**. Each note stores a self-declared examiner, UTC time, analysis identity and previous entry digest. The export covers the **entire selected case**, independent of filters. Choose a new ZIP filename. The ZIP contains manifest.json and manifest.json.sig. Extract both together and use the existing report verifier. Check both public-key fingerprints against a trusted record. The signature covers the manifest, not the ZIP container. Filenames, notes and examiner names can be sensitive. Store exports securely.

The journal checks links on read. Someone with database access could rewrite the chain or truncate its tail. Keep independent signed snapshots. Deleting a case deletes its journal. Deleting an analysis leaves earlier notes in the case. Signing establishes the exported state, not the truth of notes or the original acquisition time.

## Artifact coverage

Inspect **Analysis → Threats → artifact_inventory**. This additional analyzer reads metadata without changing risk scores. Other standard engines and sandbox limits still apply.

| Input | Scope |
|---|---|
| Classic PCAP 2.4 | At most 50,000 packet records or records beginning within 64 MiB. Ethernet classification includes a single VLAN tag. No PCAPNG or session reconstruction. |
| Windows MDMP | Up to 1,024 stream descriptors. Counts for thread, module and memory lists. No process reconstruction. |
| IMG, DD, RAW, IMA, VFD | Primary MBR entries or primary GPT with header and entry CRC checks. 512 or 4096 byte GPT sectors, 64 KiB table limit. |
| Standalone FAT12/16 volume | Up to 2,048 fixed root slots, first 100 deleted file candidates. No recursive search or file recovery. NTFS and exFAT signatures only. |

## Assisted review

In **AI Analyst → Review**, choose a perspective or run all three sequentially. This uses one configured Ollama model with separate prompts. Citation checks validate reference IDs only. Review original evidence before adopting an interpretation.
