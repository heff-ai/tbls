CREATE TABLE w12adv.`dot.table` (`a.b` Nullable(Decimal(9,2)), e Enum8('x y' = 1)) ENGINE = MergeTree ORDER BY tuple();
CREATE TABLE w12adv.repl_like (a Int8) ENGINE = ReplacingMergeTree ORDER BY a COMMENT 'コメント';
