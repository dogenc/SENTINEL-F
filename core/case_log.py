"""Local hash-linked case notes and signed snapshots. No original file reads."""
import datetime
import hashlib
import json
from pathlib import Path
from tempfile import TemporaryDirectory
import zipfile


def encode(value):
    return json.dumps(value, ensure_ascii=False, sort_keys=True, separators=(",", ":")).encode()


def now():
    return datetime.datetime.now(datetime.timezone.utc).isoformat()


def journal(con, case_id):
    rows = []
    previous = "0"*64
    for row in con.execute("SELECT entry,digest FROM case_log WHERE case_id=? ORDER BY id", (case_id,)):
        data = json.loads(row["entry"])
        digest = hashlib.sha256(encode(data)).hexdigest()
        if (data["previous"] != previous or data["case"] != case_id or
                data["number"] != len(rows)+1 or row["digest"] != digest):
            raise ValueError("Journal link mismatch. Check an independently retained signed snapshot.")
        rows.append(dict(data, digest=digest))
        previous = digest
    return rows, previous


def append(db, row, actor, note):
    actor, note = actor.strip(), note.strip()
    if not actor or not note or len(actor) > 100 or len(note) > 4000:
        raise ValueError("Enter an examiner (1–100 characters) and note (1–4000 characters).")
    with db._conn() as con:
        con.execute("BEGIN IMMEDIATE")
        stored = con.execute("SELECT case_id,sha256,analyzed_at FROM analyses WHERE id=?", (row["id"],)).fetchone()
        if not stored or not row["case_id"] or any(stored[k] != row[k] for k in stored.keys()):
            raise ValueError("Select an assigned analysis and refresh the view.")
        events, previous = journal(con, row["case_id"])
        data = dict(case=row["case_id"], number=len(events)+1, previous=previous, utc=now(),
                    examiner=actor, note=note, analysis=row["id"], sha256=row["sha256"],
                    analyzed_at=row["analyzed_at"])
        raw = encode(data)
        con.execute("INSERT INTO case_log(case_id,entry,digest) VALUES(?,?,?)",
                    (row["case_id"], raw.decode(), hashlib.sha256(raw).hexdigest()))


def manifest(db, case_id):
    with db._conn() as con:
        con.execute("BEGIN")
        case = con.execute("SELECT id,name,created_at FROM cases WHERE id=?", (case_id,)).fetchone()
        if not case:
            raise ValueError("Choose an existing case.")
        events, head = journal(con, case_id)
        analyses = []
        for record in con.execute("""SELECT id,name,sha256,analyzed_at,score,level,result_json
            FROM analyses WHERE case_id=? ORDER BY id""", (case_id,)):
            item = dict(record)
            item["result_sha256"] = hashlib.sha256(item.pop("result_json").encode()).hexdigest()
            analyses.append(item)
        return dict(schema="SENTINEL-F/case/1", created_utc=now(), case=dict(case),
                    analyses=analyses, journal=events, journal_head=head)


def export_case(db, case_id, dest, actor):
    from core.signing import sign_file, verify_file
    with TemporaryDirectory() as tmp:
        path = Path(tmp) / "manifest.json"
        path.write_bytes(encode(manifest(db, case_id)))
        sign_file(path, signer=actor)
        check = verify_file(path)
        if not check["valid"] or not check["post_quantum"]:
            raise ValueError("Hybrid signature unavailable or invalid. No export created.")
        with zipfile.ZipFile(dest, "x", compression=zipfile.ZIP_DEFLATED) as out:
            out.write(path, path.name)
            out.write(str(path)+".sig", path.name+".sig")
        return check["key_fingerprint"]
