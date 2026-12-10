# App replay

Build: `rust/app/target/debug/tbls`

Passed: 543/545

Fallback rate: 11.4% (62/545 cases answered by the original)

## Distinct differences

| Cases | Id | Where | Kind |
| ---: | --- | --- | --- |
| 1 | `d34b6843` | `file out/font/CamelizeTable.png` | binary |
| 1 | `4709f4f1` | `file out/font/comment_stars.png` | binary |
| 1 | `9b432a5f` | `file out/font/comments.png` | binary |
| 1 | `77f42ff8` | `file out/font/hyphen-table.png` | binary |
| 1 | `e26aad8f` | `file out/font/logs.png` | binary |
| 1 | `5a4283b0` | `file out/font/long_long_long_long_long_long_long_long_table_name.png` | binary |
| 1 | `030c8544` | `file out/font/post_comments.png` | binary |
| 1 | `d58433c1` | `file out/font/posts.png` | binary |
| 1 | `58ce4ce7` | `file out/font/schema.png` | binary |
| 1 | `b8211472` | `file out/font/user_options.png` | binary |
| 1 | `69b77b04` | `file out/font/users.png` | binary |
| 1 | `18e8b1b7` | `file out/png/CamelizeTable.png` | binary |
| 1 | `21257c1b` | `file out/png/comment_stars.png` | binary |
| 1 | `177ce905` | `file out/png/comments.png` | binary |
| 1 | `58670349` | `file out/png/hyphen-table.png` | binary |
| 1 | `21c242e3` | `file out/png/logs.png` | binary |
| 1 | `e32ef046` | `file out/png/long_long_long_long_long_long_long_long_table_name.png` | binary |
| 1 | `e3a9760e` | `file out/png/post_comments.png` | binary |
| 1 | `87da250d` | `file out/png/posts.png` | binary |
| 1 | `d89fbe7b` | `file out/png/schema.png` | binary |
| 1 | `6b5574e9` | `file out/png/user_options.png` | binary |
| 1 | `e9cc56cd` | `file out/png/users.png` | binary |

## Failing cases

### doc-font

Arguments: `doc my://root:mypass@localhost:33308/testdb -c testdata/font_test_tbls.yml -f out/font`

at file out/font/CamelizeTable.png (binary), length 7381 expected, 8319 got

file out/font/CamelizeTable.png:

```diff
binary content differs (7381 bytes expected, 8319 bytes got)
```

at file out/font/comment_stars.png (binary), length 74486 expected, 72737 got

file out/font/comment_stars.png:

```diff
binary content differs (74486 bytes expected, 72737 bytes got)
```

at file out/font/comments.png (binary), length 107173 expected, 104383 got

file out/font/comments.png:

```diff
binary content differs (107173 bytes expected, 104383 bytes got)
```

at file out/font/hyphen-table.png (binary), length 9251 expected, 9927 got

file out/font/hyphen-table.png:

```diff
binary content differs (9251 bytes expected, 9927 bytes got)
```

at file out/font/logs.png (binary), length 15798 expected, 15714 got

file out/font/logs.png:

```diff
binary content differs (15798 bytes expected, 15714 bytes got)
```

at file out/font/long_long_long_long_long_long_long_long_table_name.png (binary), length 10204 expected, 15581 got

file out/font/long_long_long_long_long_long_long_long_table_name.png:

```diff
binary content differs (10204 bytes expected, 15581 bytes got)
```

at file out/font/post_comments.png (binary), length 30663 expected, 30145 got

file out/font/post_comments.png:

```diff
binary content differs (30663 bytes expected, 30145 bytes got)
```

at file out/font/posts.png (binary), length 76899 expected, 74766 got

file out/font/posts.png:

```diff
binary content differs (76899 bytes expected, 74766 bytes got)
```

at file out/font/schema.png (binary), length 239808 expected, 241322 got

file out/font/schema.png:

```diff
binary content differs (239808 bytes expected, 241322 bytes got)
```

at file out/font/user_options.png (binary), length 39406 expected, 38222 got

file out/font/user_options.png:

```diff
binary content differs (39406 bytes expected, 38222 bytes got)
```

at file out/font/users.png (binary), length 123347 expected, 121988 got

file out/font/users.png:

```diff
binary content differs (123347 bytes expected, 121988 bytes got)
```

### doc-png

Arguments: `doc my://root:mypass@localhost:33308/testdb -c testdata/test_tbls.yml -t png -f out/png`

at file out/png/CamelizeTable.png (binary), length 7381 expected, 7356 got

file out/png/CamelizeTable.png:

```diff
binary content differs (7381 bytes expected, 7356 bytes got)
```

at file out/png/comment_stars.png (binary), length 87706 expected, 88252 got

file out/png/comment_stars.png:

```diff
binary content differs (87706 bytes expected, 88252 bytes got)
```

at file out/png/comments.png (binary), length 106780 expected, 107192 got

file out/png/comments.png:

```diff
binary content differs (106780 bytes expected, 107192 bytes got)
```

at file out/png/hyphen-table.png (binary), length 9251 expected, 9220 got

file out/png/hyphen-table.png:

```diff
binary content differs (9251 bytes expected, 9220 bytes got)
```

at file out/png/logs.png (binary), length 96680 expected, 97165 got

file out/png/logs.png:

```diff
binary content differs (96680 bytes expected, 97165 bytes got)
```

at file out/png/long_long_long_long_long_long_long_long_table_name.png (binary), length 10204 expected, 8904 got

file out/png/long_long_long_long_long_long_long_long_table_name.png:

```diff
binary content differs (10204 bytes expected, 8904 bytes got)
```

at file out/png/post_comments.png (binary), length 18532 expected, 18581 got

file out/png/post_comments.png:

```diff
binary content differs (18532 bytes expected, 18581 bytes got)
```

at file out/png/posts.png (binary), length 80739 expected, 81484 got

file out/png/posts.png:

```diff
binary content differs (80739 bytes expected, 81484 bytes got)
```

at file out/png/schema.png (binary), length 227295 expected, 225618 got

file out/png/schema.png:

```diff
binary content differs (227295 bytes expected, 225618 bytes got)
```

at file out/png/user_options.png (binary), length 34234 expected, 34744 got

file out/png/user_options.png:

```diff
binary content differs (34234 bytes expected, 34744 bytes got)
```

at file out/png/users.png (binary), length 117120 expected, 118625 got

file out/png/users.png:

```diff
binary content differs (117120 bytes expected, 118625 bytes got)
```
