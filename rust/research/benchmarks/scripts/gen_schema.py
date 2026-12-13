#!/usr/bin/env python3
"""Generate a synthetic PostgreSQL schema (DDL) for the tbls benchmarks.

usage: gen_schema.py NAME TABLES AVG_COLS AVG_FKS SEED > out.sql
Deterministic for a given seed. Tables reference earlier tables only (acyclic FKs),
every FK column is indexed, ~60% of columns and every table carry a comment, and one
view per 50 tables joins a table with its first parent.
"""
import random, sys

name, ntables, avg_cols, avg_fks, seed = sys.argv[1], int(sys.argv[2]), float(sys.argv[3]), float(sys.argv[4]), int(sys.argv[5])
rnd = random.Random(seed)
TYPES = ["integer", "bigint", "smallint", "text", "varchar(255)", "varchar(64)", "boolean",
         "timestamp with time zone", "date", "numeric(12,2)", "jsonb", "uuid", "double precision", "bytea"]
WORDS = ["account", "order", "invoice", "item", "user", "product", "payment", "shipment", "address",
         "customer", "vendor", "ledger", "audit", "event", "session", "token", "profile", "review",
         "category", "tag", "media", "report", "schedule", "task", "project", "team", "contract"]
out = sys.stdout.write
out("SET client_min_messages = warning;\n")
schemas = ["public", "sales", "ops"]
for s in schemas[1:]:
    out(f"CREATE SCHEMA IF NOT EXISTS {s};\n")
tables = []
ncols_total = nfk_total = 0
for i in range(ntables):
    schema = schemas[0] if i % 5 < 3 else schemas[1 + (i % 2)]
    t = f"{WORDS[i % len(WORDS)]}_{i:05d}"
    fq = t if schema == "public" else f"{schema}.{t}"
    ncols = max(4, int(rnd.gauss(avg_cols, avg_cols / 4)))
    nfk = 0 if not tables else min(len(tables), max(0, int(round(rnd.gauss(avg_fks, 1.2)))))
    parents = rnd.sample(tables, nfk) if nfk else []
    cols = ["  id bigserial PRIMARY KEY"]
    comments = []
    fkcols = []
    for p in parents:
        c = f"{p[1]}_id"
        cols.append(f"  {c} bigint NOT NULL" if rnd.random() < 0.7 else f"  {c} bigint")
        fkcols.append((c, p))
    for j in range(ncols - 1 - len(parents)):
        ty = TYPES[rnd.randrange(len(TYPES))]
        cn = f"{WORDS[rnd.randrange(len(WORDS))]}_{j:02d}"
        d = ""
        if ty == "boolean" and rnd.random() < 0.5:
            d = " NOT NULL DEFAULT false"
        elif ty == "integer" and rnd.random() < 0.3:
            d = " NOT NULL DEFAULT 0"
        elif ty.startswith("timestamp") and rnd.random() < 0.5:
            d = " NOT NULL DEFAULT now()"
        cols.append(f"  {cn} {ty}{d}")
        if rnd.random() < 0.6:
            comments.append((cn, f"{cn.replace('_', ' ')} of {t}"))
    if rnd.random() < 0.2 and ncols > 3:
        cols.append(f"  CONSTRAINT {t}_chk CHECK (id > 0)")
    out(f"CREATE TABLE {fq} (\n" + ",\n".join(cols) + "\n);\n")
    out(f"COMMENT ON TABLE {fq} IS 'Synthetic table {t} ({name} schema)';\n")
    for cn, cm in comments:
        out(f"COMMENT ON COLUMN {fq}.{cn} IS '{cm}';\n")
    for c, p in fkcols:
        out(f"ALTER TABLE {fq} ADD CONSTRAINT {t}_{c}_fk FOREIGN KEY ({c}) REFERENCES {p[0]}(id);\n")
        out(f"CREATE INDEX {t}_{c}_idx ON {fq} ({c});\n")
    ncols_total += ncols
    nfk_total += len(fkcols)
    tables.append((fq, t))
    if fkcols and i % 50 == 49:
        c, p = fkcols[0]
        out(f"CREATE VIEW {fq}_v AS SELECT a.id, a.{c}, b.id AS parent_id FROM {fq} a JOIN {p[0]} b ON a.{c} = b.id;\n")
sys.stderr.write(f"{name}: tables={ntables} columns~={ncols_total} fks={nfk_total}\n")
