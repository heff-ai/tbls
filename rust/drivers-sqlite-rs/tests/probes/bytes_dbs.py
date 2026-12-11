"""Build SQLite databases whose schema text is not valid UTF-8 (ADR-018 / D3 probe inputs).

Tables, columns, types, defaults, indexes, views, triggers and foreign keys are created with
placeholder names, then `sqlite_master` is rewritten (writable_schema) so that the placeholders
become bytes Go's utf8.DecodeRune rejects (a lone 0xFF, a truncated 3-byte sequence, a lone
continuation byte, an encoded surrogate), a real U+10FFFF, and names that sort differently by
bytes than by their escaped form. UTF-16 databases get lone surrogates and odd-length text.

usage: python3 -I bytes_dbs.py <out dir>
"""

import os
import sqlite3
import sys

SUBST = {
    "ZZA": b"\xff",
    "ZZB": b"\xe2\x82",
    "ZZC": b"\x80",
    "ZZD": b"\xed\xa0\x80",
    "ZZE": "\U0010ffff".encode(),
    "ZZF": "é".encode(),
}

SCHEMA = """
CREATE TABLE "tZZA" (id INTEGER PRIMARY KEY, "cZZB" TEXTZZC DEFAULT 'dZZA', name TEXT NOT NULL, "wZZE" INT);
CREATE TABLE "uZZC" (id INTEGER PRIMARY KEY, t_id INTEGER REFERENCES "tZZA" (id), "vZZD" VARCHAR(10) CHECK ("vZZD" != 'xZZA'));
CREATE TABLE "uZZF" (id INTEGER PRIMARY KEY, label TEXT DEFAULT 'ZZF');
CREATE TABLE "aZZE" (id INTEGER PRIMARY KEY, "ZZAZZAZZA" TEXT, "nZZBnZZB" TEXT, "z" TEXT);
CREATE INDEX "iZZA" ON "tZZA" ("cZZB", name);
CREATE UNIQUE INDEX "jZZC" ON "uZZC" (t_id, "vZZD");
CREATE VIEW "vZZA" AS SELECT "tZZA".id, "cZZB" AS "aliasZZB", 'litZZA' AS lit FROM "tZZA" JOIN "uZZC" ON "uZZC".t_id = "tZZA".id;
CREATE TRIGGER "gZZB" AFTER INSERT ON "tZZA" BEGIN SELECT 'ZZA'; END;
"""


def rewrite(path, text_sql):
    con = sqlite3.connect(path)
    con.executescript(text_sql)
    con.commit()
    con.execute("PRAGMA writable_schema = 1")
    for k, v in SUBST.items():
        for col in ("sql", "name", "tbl_name"):
            con.execute(
                f"UPDATE sqlite_master SET {col} = CAST(replace(CAST({col} AS BLOB), CAST(? AS BLOB), ?) AS TEXT) "
                f"WHERE {col} IS NOT NULL",
                (k, v),
            )
    con.commit()
    con.close()


def utf16(path, enc, broken=False):
    con = sqlite3.connect(path)
    con.execute(f"PRAGMA encoding = '{enc}'")
    con.executescript(
        """
CREATE TABLE "sQQ4" (id INTEGER PRIMARY KEY, "cQQ3" TEXT DEFAULT 'QQ1z', "pQQ4" INT DEFAULT 'QQ2', q TEXT DEFAULT 'QQ5_');
CREATE TABLE "kQQ3" (id INTEGER PRIMARY KEY, s_id INTEGER REFERENCES "sQQ4" (id));
CREATE INDEX "xQQ4" ON "sQQ4" ("cQQ3");
CREATE VIEW "wQQ4" AS SELECT "cQQ3", 'QQ1!' AS lit FROM "sQQ4";
CREATE TRIGGER "rQQ3" AFTER INSERT ON "sQQ4" BEGIN SELECT 1; END;
"""
    )
    con.commit()
    le = enc.lower().endswith("le")
    codec = "utf-16-le" if le else "utf-16-be"
    units = {
        "QQ1": [0xD800],  # lone high surrogate
        "QQ2": [0xDC00, 0x0041],  # low surrogate then 'A' (SQLite's formula)
        "QQ3": [0xFFFE],
        "QQ4": [0xD83D, 0xDE00],  # a real pair
        "QQ5": [0xDBFF],
    }
    rows = con.execute("SELECT rowid, type, name, tbl_name, sql FROM sqlite_master").fetchall()
    con.execute("PRAGMA writable_schema = 1")
    for rowid, _typ, name, tbl, sql in rows:
        vals = []
        for v in (name, tbl, sql):
            if v is None:
                vals.append(None)
                continue
            b = v.encode(codec)
            for k, us in units.items():
                b = b.replace(k.encode(codec), b"".join(u.to_bytes(2, "little" if le else "big") for u in us))
            vals.append(b)
        # CAST(blob AS TEXT) stores the bytes as they are, in the database encoding.
        con.execute(
            "UPDATE sqlite_master SET name = CAST(? AS TEXT), tbl_name = CAST(? AS TEXT), "
            "sql = CAST(? AS TEXT) WHERE rowid = ?",
            (vals[0], vals[1], vals[2], rowid),
        )
    con.execute("PRAGMA writable_schema = 1")
    # A surrogate at the very end of a text has no unit to combine with: SQLite writes it as
    # its own three bytes (ED A0 80), not UTF-8. At the end of a comment it keeps the SQL valid.
    lone = (0xD800).to_bytes(2, "little" if le else "big")
    if broken:
        # Inside a quoted name it swallows the closing quote instead (a syntax error).
        con.execute(
            "UPDATE sqlite_master SET sql = CAST(CAST(sql AS BLOB) || ? AS TEXT), "
            "name = CAST(CAST(name AS BLOB) || ? AS TEXT) WHERE type = 'index'",
            (lone, lone),
        )
    else:
        con.execute(
            "UPDATE sqlite_master SET sql = CAST(CAST(sql AS BLOB) || ? AS TEXT) WHERE sql IS NOT NULL",
            (" --".encode(codec) + lone,),
        )
        if not le:
            # A trigger name that no longer matches its SQL: malformed database schema.
            con.execute(
                "UPDATE sqlite_master SET name = CAST(CAST(name AS BLOB) || ? AS TEXT) "
                "WHERE type = 'trigger'",
                (lone,),
            )
    # An odd number of bytes: SQLite drops the last one.
    con.execute(
        "UPDATE sqlite_master SET sql = CAST(CAST(sql AS BLOB) || X'41' AS TEXT) WHERE type = 'trigger'"
    )
    con.commit()
    con.close()


def main():
    out = sys.argv[1]
    os.makedirs(out, exist_ok=True)
    for name in ("bytes8.db", "utf16le.db", "utf16be.db", "utf16err.db"):
        p = os.path.join(out, name)
        if os.path.exists(p):
            os.remove(p)
    rewrite(os.path.join(out, "bytes8.db"), SCHEMA)
    utf16(os.path.join(out, "utf16le.db"), "UTF-16le")
    utf16(os.path.join(out, "utf16be.db"), "UTF-16be")
    utf16(os.path.join(out, "utf16err.db"), "UTF-16le", broken=True)


if __name__ == "__main__":
    main()
