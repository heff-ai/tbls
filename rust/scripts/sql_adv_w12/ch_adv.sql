DROP DATABASE IF EXISTS w12adv;
CREATE DATABASE w12adv COMMENT 'adv db';
CREATE TABLE w12adv.t1 (
  id UInt64 COMMENT 'id | pipe\nnl',
  s LowCardinality(Nullable(String)),
  m Map(String, Array(Nullable(UInt8))),
  tup Tuple(a Int32, `b c` String),
  e Enum8('a' = 1, 'b''c' = 2, 'ü' = -3),
  e16 Enum16('x' = 1000),
  d256 Decimal256(20),
  ip6 IPv6,
  ip4 IPv4,
  dt64 DateTime64(6, 'Asia/Tokyo'),
  dt DateTime('UTC'),
  dd Date32,
  af AggregateFunction(uniq, UInt64),
  saf SimpleAggregateFunction(sum, Float64),
  nst Nested(k String, v Int64),
  i256 Int256,
  u128 UInt128,
  fx FixedString(3),
  uu UUID,
  pt Point,
  mp MultiPolygon,
  var Variant(String, UInt64),
  mat UInt64 MATERIALIZED id * 2,
  ali UInt64 ALIAS id + 1,
  def String DEFAULT 'x' CODEC(ZSTD(3)),
  ttlc DateTime DEFAULT now() TTL ttlc + INTERVAL 1 DAY,
  INDEX idx_s s TYPE bloom_filter GRANULARITY 4,
  PROJECTION p1 (SELECT id, s ORDER BY s)
) ENGINE = MergeTree PARTITION BY toYYYYMM(dt) ORDER BY (id) SAMPLE BY id
SETTINGS index_granularity = 1024
COMMENT 'table | comment';
CREATE TABLE w12adv.`weird name 🎉` (`col.x` Int8) ENGINE = Memory;
CREATE TABLE w12adv.lg (a String) ENGINE = Log;
CREATE TABLE w12adv.nl (a String) ENGINE = Null;
CREATE TABLE w12adv.buf AS w12adv.lg ENGINE = Buffer(w12adv, lg, 1, 10, 100, 10000, 1000000, 10000000, 100000000);
CREATE TABLE w12adv.dist AS w12adv.lg ENGINE = Distributed(default, w12adv, lg);
CREATE TABLE w12adv.jn (k UInt64, v String) ENGINE = Join(ANY, LEFT, k);
CREATE VIEW w12adv.v1 AS SELECT id, s FROM w12adv.t1 WHERE id > 1;
CREATE MATERIALIZED VIEW w12adv.mv1 ENGINE = SummingMergeTree ORDER BY id AS SELECT id, count() AS c FROM w12adv.t1 GROUP BY id;
CREATE TABLE w12adv.target (id UInt64, c UInt64) ENGINE = MergeTree ORDER BY id;
CREATE MATERIALIZED VIEW w12adv.mv2 TO w12adv.target AS SELECT id, count() AS c FROM w12adv.t1 GROUP BY id;
CREATE DICTIONARY w12adv.dict1 (k UInt64, v String) PRIMARY KEY k SOURCE(CLICKHOUSE(TABLE 'jn' DB 'w12adv')) LIFETIME(0) LAYOUT(FLAT());
CREATE TABLE w12adv.js (j JSON) ENGINE = Memory;
