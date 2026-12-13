# Specification decoding corpus

`cases.tsv`: one case per line, `<kind> <hex BSON>` TAB `<Go result>`. Kinds: `coll`
(`bson.Unmarshal` into `mongo.CollectionSpecification`), `index` (into
`mongo.IndexSpecification`: name, version, unique, `KeysDocument.String()`), `raw`
(`bson.Raw(bytes).String()` of arbitrary, partly mutated bytes). The inputs are generated
(field names in several cases, every BSON type, nested documents); the results come from a
Go program built against mongo-go-driver v1.17.10 from the module cache (tbls' `go.mod`),
reading the input lines on stdin and printing `OK ...` or `ERR <err>`; recorded 2026-12-11
(wave 11, P9). `src/mongodb.rs` `specifications_match_go` replays them.
