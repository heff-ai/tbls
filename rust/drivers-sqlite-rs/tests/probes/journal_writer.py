"""Writer for journal_probe.py: runs schema-changing transactions on a SQLite database until
it is killed (SIGKILL from the probe), leaving whatever a crash leaves: hot rollback journals
(one or several headers, nRec 0 / counted / 0xffffffff), torn database pages, WAL files.

usage: python3 -I journal_writer.py <db> <scenario> <seed>
"""

import random
import sqlite3
import sys


def ddl_round(cur, rnd, n):
    for _ in range(rnd.randint(1, 6)):
        k = rnd.randint(0, 10**6)
        op = rnd.random()
        if op < 0.45:
            cols = ", ".join(
                f"c{i}_{k} {rnd.choice(['INTEGER', 'TEXT', 'BLOB', 'REAL'])} DEFAULT '{'x' * rnd.randint(0, 300)}'"
                for i in range(rnd.randint(1, 12))
            )
            cur.execute(f"CREATE TABLE IF NOT EXISTS t_{k} (id INTEGER PRIMARY KEY, {cols})")
            cur.execute(f"CREATE INDEX IF NOT EXISTS i_{k} ON t_{k} (id, c0_{k})")
        elif op < 0.6:
            rows = cur.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 't\\_%' ESCAPE '\\' ORDER BY random() LIMIT 1"
            ).fetchall()
            if rows:
                cur.execute(f"DROP TABLE {rows[0][0]}")
        elif op < 0.75:
            rows = cur.execute(
                "SELECT name FROM sqlite_master WHERE type = 'table' AND name LIKE 't\\_%' ESCAPE '\\' ORDER BY random() LIMIT 1"
            ).fetchall()
            if rows:
                cur.execute(f"ALTER TABLE {rows[0][0]} RENAME TO r_{k}")
        elif op < 0.85:
            cur.execute(
                f"CREATE VIEW IF NOT EXISTS v_{k} AS SELECT id, name FROM base WHERE id > {k} -- {'y' * rnd.randint(0, 900)}"
            )
        else:
            cur.execute(
                f"CREATE TRIGGER IF NOT EXISTS g_{k} AFTER INSERT ON base BEGIN SELECT {k}; END"
            )
        # Data churn interleaves data and schema pages and spills the small cache.
        cur.executemany(
            "INSERT INTO base (name, pad) VALUES (?, ?)",
            [(f"n{n}_{j}", "p" * rnd.randint(0, 2000)) for j in range(rnd.randint(0, 40))],
        )


def main():
    db, scenario, seed = sys.argv[1], sys.argv[2], int(sys.argv[3])
    rnd = random.Random(seed)
    con = sqlite3.connect(db, isolation_level=None)
    cur = con.cursor()
    cur.execute(f"PRAGMA cache_size = {rnd.choice([2, 5, 20, 2000])}")
    cur.execute(f"PRAGMA synchronous = {rnd.choice(['OFF', 'NORMAL', 'FULL'])}")
    if scenario == "persist":
        cur.execute("PRAGMA journal_mode = PERSIST")
    elif scenario == "truncate":
        cur.execute("PRAGMA journal_mode = TRUNCATE")
    elif scenario in ("wal", "wal_to_delete"):
        cur.execute("PRAGMA journal_mode = WAL")
        cur.execute("PRAGMA wal_autocheckpoint = 0")
    n = 0
    while True:
        n += 1
        if scenario == "vacuum":
            cur.execute(f"PRAGMA page_size = {rnd.choice([512, 1024, 2048, 4096, 8192, 16384, 65536])}")
            if rnd.random() < 0.5:
                cur.execute("BEGIN")
                ddl_round(cur, rnd, n)
                cur.execute("COMMIT")
            cur.execute("VACUUM")
            continue
        if scenario == "wal_to_delete" and n % 3 == 0:
            cur.execute(f"PRAGMA journal_mode = {rnd.choice(['DELETE', 'WAL'])}")
        if scenario == "wal" and n % 4 == 0:
            cur.execute(f"PRAGMA wal_checkpoint({rnd.choice(['PASSIVE', 'FULL', 'TRUNCATE'])})")
        cur.execute("BEGIN")
        ddl_round(cur, rnd, n)
        if rnd.random() < 0.1:
            cur.execute("ROLLBACK")
        else:
            cur.execute("COMMIT")


if __name__ == "__main__":
    main()
