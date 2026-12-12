"""Read-only triage queries. No sample paths, external clients or GUI dependencies."""
import re

PAGE = 100
DIGEST = re.compile(r"[a-fA-F0-9]{64}")


def snapshot(db, case=None, search="", high=False, offset=0, pivot=None):
    """Return one page and totals for the same SQLite snapshot."""
    where, args = [], []
    if case == 0:
        where.append("a.case_id IS NULL")
    elif case is not None:
        where.append("a.case_id=?")
        args.append(case)
    if high:
        where.append("a.level IN ('HIGH RISK','CRITICAL')")
    if search.strip():
        where.append("""(instr(lower(a.name),lower(?)) OR instr(lower(a.sha256),lower(?))
            OR instr(lower(a.headline),lower(?)) OR EXISTS (SELECT 1 FROM iocs s
            WHERE s.analysis_id=a.id AND instr(lower(s.value),lower(?))))""")
        args.extend([search.strip()] * 4)
    if pivot:
        where.append("EXISTS (SELECT 1 FROM iocs p WHERE p.analysis_id=a.id AND p.type=? AND p.value=?)")
        args.extend(pivot)
    source = " FROM analyses a WHERE " + (" AND ".join(where) or "1")
    valid = "length(a.sha256)=64 AND a.sha256 NOT GLOB '*[^0-9a-fA-F]*'"
    with db._conn() as con:
        con.execute("BEGIN")
        totals = dict(con.execute("""SELECT count(*) AS total,
            count(DISTINCT CASE WHEN """ + valid + """ THEN lower(a.sha256) END) AS files,
            count(CASE WHEN a.level IN ('HIGH RISK','CRITICAL') THEN 1 END) AS high,
            max(a.score) AS peak""" + source, args).fetchone())
        offset = min(max(0, offset), max(0, (totals["total"] - 1) // PAGE * PAGE))
        rows = con.execute("""SELECT a.id,a.case_id,a.name,a.sha256,a.analyzed_at,a.kind,
            a.level,a.score,a.headline""" + source +
            " ORDER BY a.score DESC,a.analyzed_at DESC,a.id DESC LIMIT ? OFFSET ?",
            args + [PAGE, offset]).fetchall()
        # A repeat scan of the same bytes must not count as another file.
        links = con.execute("""SELECT i.type,i.value,count(DISTINCT lower(a.sha256)) AS files
            FROM iocs i JOIN analyses a ON a.id=i.analysis_id WHERE """ + valid +
            " AND " + (" AND ".join(where) or "1") +
            """ AND i.value<>'' GROUP BY i.type,i.value HAVING files>1
            ORDER BY files DESC,i.type,i.value LIMIT 50""", args).fetchall()
        return totals, [dict(r) for r in rows], [dict(r) for r in links], offset


def peers(db, row):
    """Only explicit case siblings. Exclude the selected hash and collapse rescans."""
    if not row.get("case_id") or not DIGEST.fullmatch(row.get("sha256") or ""):
        return []
    return db._query("""WITH ranked AS (
        SELECT id,name,level,score,headline,
        row_number() OVER (PARTITION BY lower(sha256) ORDER BY analyzed_at DESC,id DESC) AS n
        FROM analyses WHERE case_id=? AND lower(sha256)<>lower(?) AND length(sha256)=64
        AND sha256 NOT GLOB '*[^0-9a-fA-F]*')
        SELECT id,name,level,score,headline FROM ranked WHERE n=1
        ORDER BY score DESC,id DESC LIMIT 12""", (row["case_id"], row["sha256"]))


def matches(row, result):
    """SQLite may reuse IDs after deletion. Reject stale table selections."""
    meta = (result or {}).get("history") or {}
    digest = ((result or {}).get("hashes") or {}).get("sha256") or ""
    return (meta.get("id") == row["id"] and meta.get("case_id") == row["case_id"]
            and meta.get("analyzed_at") == row["analyzed_at"]
            and digest.lower() == row["sha256"].lower())


def artex_hits(digest, findings):
    """Only explicit digest tokens in already loaded findings. Never send evidence."""
    if not DIGEST.fullmatch(digest or ""):
        return []
    token = re.compile(r"(?<![0-9a-z_])" + digest + r"(?![0-9a-z_])", re.I)
    def contains(value, depth=0):
        if depth > 8:
            return False
        if isinstance(value, str):
            return bool(token.search(value))
        if isinstance(value, (list, dict)):
            parts = value.values() if isinstance(value, dict) else value
            return any(contains(v, depth + 1) for v in parts)
        return False
    return [i for i, finding in enumerate(findings) if contains(finding)]
