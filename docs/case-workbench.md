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
