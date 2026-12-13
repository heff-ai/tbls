# App replay

Build: `rust/app/target/debug/tbls`

Passed: 505/545

Fallback rate: 0.0% (0/545 cases answered by the original)

## Distinct differences

| Cases | Id | Where | Kind |
| ---: | --- | --- | --- |
| 18 | `6df3d290` | `stdout` | lines added |
| 12 | `5fd922fc` | `status` | 0→1 |
| 5 | `91d4bc04` | `stdout $.functions` | length |
| 2 | `bd5b8e67` | `stdout $.functions` | extra key |
| 1 | `4111d5fd` | `file out/detect_relations_singular/README.md` | lines added |
| 1 | `ab3961e8` | `file out/detect_relations_singular/schema.json $.functions` | length |
| 1 | `a7d4add6` | `file out/detect_relations/README.md` | lines added |
| 1 | `15002241` | `file out/detect_relations/schema.json $.functions` | length |
| 1 | `acaa22da` | `file out/dict/README.md` | text |
| 1 | `c56e1446` | `file out/dict/schema.json $.functions` | length |
| 1 | `19da502a` | `file out/env_mysql56/README.md` | lines added |
| 1 | `02cf4c36` | `file out/env_mysql56/schema.json $.functions` | extra key |
| 1 | `676c850d` | `file out/exclude/README.md` | lines added |
| 1 | `3fcbe550` | `file out/exclude/schema.json $.functions` | length |
| 1 | `e5018152` | `file out/font/README.md` | lines added |
| 1 | `8bdf0c3b` | `file out/font/schema.json $.functions` | length |
| 1 | `e5f1c7a3` | `file out/hide_not_related_column/README.md` | lines added |
| 1 | `1bd88757` | `file out/hide_not_related_column/schema.json $.functions` | length |
| 1 | `e0114ea6` | `file out/hide/README.md` | lines added |
| 1 | `b6bf3908` | `file out/hide/schema.json $.functions` | length |
| 1 | `eeb4fbce` | `file out/mariadb/README.md` | lines added |
| 1 | `79ba4263` | `file out/mariadb/schema.json $.functions` | extra key |
| 1 | `65683b42` | `file out/mermaid/README.md` | lines added |
| 1 | `46f0640f` | `file out/mermaid/schema.json $.functions` | length |
| 1 | `0740ca59` | `file out/mysql/README.md` | lines added |
| 1 | `7643f674` | `file out/mysql/schema.json $.functions` | length |
| 1 | `64672754` | `file out/mysql56/README.md` | lines added |
| 1 | `f9f6e36e` | `file out/mysql56/schema.json $.functions` | extra key |
| 1 | `3736f209` | `file out/number/README.md` | lines added |
| 1 | `269be8b5` | `file out/number/schema.json $.functions` | length |
| 1 | `34cfddb9` | `file out/png/README.md` | lines added |
| 1 | `3a7f1bf3` | `file out/png/schema.json $.functions` | length |
| 1 | `86117116` | `file out/viewpoints/README.md` | lines added |
| 1 | `df0d6941` | `file out/viewpoints/schema.json $.functions` | length |

## Failing cases

### diff-detect-relations-singular

Arguments: `diff my://root:mypass@localhost:33308/relations_singular -c testdata/test_tbls_detect_relations_singular.yml sample/detect_relations_singular`

at status (0→1)

status:

```diff
expected exit code 0, got exit code 1
```

at stdout (lines added), line 1, length 0 expected, 470 got

stdout:

```diff
+ diff 'sample/detect_relations_singular/README.md' 'tbls doc my://root:*****@localhost:33308/relations_singular'
+ --- sample/detect_relations_singular/README.md
+ +++ tbls doc my://root:*****@localhost:33308/relations_singular
+ @@ -28,6 +28,8 @@
+  | ---- | ------- | ------- | ---- |
+  | CustomerLevel | varchar | credit decimal | FUNCTION |
+  | GetAllComments |  |  | PROCEDURE |
+ +| fn1 | int | a int | FUNCTION |
+ +| proc1 |  | a int; b varchar | PROCEDURE |
+  
+  ## Relations
+  
```

### diff-detect-relations

Arguments: `diff my://root:mypass@localhost:33308/relations -c testdata/test_tbls_detect_relations.yml sample/detect_relations`

at status (0→1)

status:

```diff
expected exit code 0, got exit code 1
```

at stdout (lines added), line 1, length 0 expected, 434 got

stdout:

```diff
+ diff 'sample/detect_relations/README.md' 'tbls doc my://root:*****@localhost:33308/relations'
+ --- sample/detect_relations/README.md
+ +++ tbls doc my://root:*****@localhost:33308/relations
+ @@ -29,6 +29,8 @@
+  | ---- | ------- | ------- | ---- |
+  | CustomerLevel | varchar | credit decimal | FUNCTION |
+  | GetAllComments |  |  | PROCEDURE |
+ +| fn1 | int | a int | FUNCTION |
+ +| proc1 |  | a int; b varchar | PROCEDURE |
+  
+  ## Relations
+  
```

### diff-dict

Arguments: `diff my://root:mypass@localhost:33308/testdb -c testdata/dict_test_tbls.yml sample/dict`

at status (0→1)

status:

```diff
expected exit code 0, got exit code 1
```

at stdout (lines added), line 1, length 0 expected, 851 got

stdout:

```diff
+ diff 'sample/dict/README.md' 'tbls doc my://root:*****@localhost:33308/testdb'
+ --- sample/dict/README.md
+ +++ tbls doc my://root:*****@localhost:33308/testdb
+ @@ -17,10 +17,12 @@
+  
+  ## Stored procedures and functions
+  
+ -| 名前           | ReturnType | Arguments      | タイプ    |
+ -| -------------- | ---------- | -------------- | --------- |
+ -| CustomerLevel  | varchar    | credit decimal | FUNCTION  |
+ -| GetAllComments |            |                | PROCEDURE |
+ +| 名前           | ReturnType | Arguments        | タイプ    |
+ +| -------------- | ---------- | ---------------- | --------- |
+ +| CustomerLevel  | varchar    | credit decimal   | FUNCTION  |
+ +| GetAllComments |            |                  | PROCEDURE |
+ +| fn1            | int        | a int            | FUNCTION  |
+ +| proc1          |            | a int; b varchar | PROCEDURE |
+  
+  ## ER図
+  
```

### diff-env-mysql56

Arguments: `diff -c testdata/test_tbls.yml`

at status (0→1)

status:

```diff
expected exit code 0, got exit code 1
```

at stdout (lines added), line 1, length 0 expected, 552 got

stdout:

```diff
+ diff 'sample/mysql56/README.md' 'tbls doc my://root:*****@localhost:33306/testdb'
+ --- sample/mysql56/README.md
+ +++ tbls doc my://root:*****@localhost:33306/testdb
+ @@ -22,6 +22,13 @@
+  | [user_options](user_options.md) | 4 | User options table | BASE TABLE |  |
+  | [users](users.md) | 6 | Users table | BASE TABLE |  |
+  
+ +## Stored procedures and functions
+ +
+ +| Name | ReturnType | Arguments | Type |
+ +| ---- | ------- | ------- | ---- |
+ +| fn1 | int | a int | FUNCTION |
+ +| proc1 |  | a int; b varchar | PROCEDURE |
+ +
+  ## Relations
+  
+  ![er](schema.svg)
```

### diff-exclude

Arguments: `diff my://root:mypass@localhost:33308/testdb -c testdata/exclude_test_tbls.yml sample/exclude`

at status (0→1)

status:

```diff
expected exit code 0, got exit code 1
```

at stdout (lines added), line 1, length 0 expected, 410 got

stdout:

```diff
+ diff 'sample/exclude/README.md' 'tbls doc my://root:*****@localhost:33308/testdb'
+ --- sample/exclude/README.md
+ +++ tbls doc my://root:*****@localhost:33308/testdb
+ @@ -19,6 +19,8 @@
+  | ---- | ------- | ------- | ---- |
+  | CustomerLevel | varchar | credit decimal | FUNCTION |
+  | GetAllComments |  |  | PROCEDURE |
+ +| fn1 | int | a int | FUNCTION |
+ +| proc1 |  | a int; b varchar | PROCEDURE |
+  
+  ## Relations
+  
```

### diff-hide-not-related-column

Arguments: `diff my://root:mypass@localhost:33308/testdb -c testdata/test_tbls_hide_not_related_column.yml sample/hide_not_related_column`

at status (0→1)

status:

```diff
expected exit code 0, got exit code 1
```

at stdout (lines added), line 1, length 0 expected, 442 got

stdout:

```diff
+ diff 'sample/hide_not_related_column/README.md' 'tbls doc my://root:*****@localhost:33308/testdb'
+ --- sample/hide_not_related_column/README.md
+ +++ tbls doc my://root:*****@localhost:33308/testdb
+ @@ -29,6 +29,8 @@
+  | ---- | ------- | ------- | ---- |
+  | CustomerLevel | varchar | credit decimal | FUNCTION |
+  | GetAllComments |  |  | PROCEDURE |
+ +| fn1 | int | a int | FUNCTION |
+ +| proc1 |  | a int; b varchar | PROCEDURE |
+  
+  ## Relations
+  
```

### diff-hide

Arguments: `diff my://root:mypass@localhost:33308/testdb -c testdata/hide_test_tbls.yml sample/hide`

at status (0→1)

status:

```diff
expected exit code 0, got exit code 1
```

at stdout (lines added), line 1, length 0 expected, 404 got

stdout:

```diff
+ diff 'sample/hide/README.md' 'tbls doc my://root:*****@localhost:33308/testdb'
+ --- sample/hide/README.md
+ +++ tbls doc my://root:*****@localhost:33308/testdb
+ @@ -25,6 +25,8 @@
+  | ---- | ------- | ------- | ---- |
+  | CustomerLevel | varchar | credit decimal | FUNCTION |
+  | GetAllComments |  |  | PROCEDURE |
+ +| fn1 | int | a int | FUNCTION |
+ +| proc1 |  | a int; b varchar | PROCEDURE |
+  
+  ## Relations
+  
```

### diff-mariadb

Arguments: `diff maria://root:mypass@localhost:33309/testdb -c testdata/test_tbls.yml sample/mariadb`

at status (0→1)

status:

```diff
expected exit code 0, got exit code 1
```

at stdout (lines added), line 1, length 0 expected, 558 got

stdout:

```diff
+ diff 'sample/mariadb/README.md' 'tbls doc maria://root:*****@localhost:33309/testdb'
+ --- sample/mariadb/README.md
+ +++ tbls doc maria://root:*****@localhost:33309/testdb
+ @@ -23,6 +23,13 @@
+  | [users](users.md) | 6 | Users table | BASE TABLE |  |
+  | [user_options](user_options.md) | 4 | User options table | BASE TABLE |  |
+  
+ +## Stored procedures and functions
+ +
+ +| Name | ReturnType | Arguments | Type |
+ +| ---- | ------- | ------- | ---- |
+ +| fn1 | int | a int | FUNCTION |
+ +| proc1 |  | a int; b varchar | PROCEDURE |
+ +
+  ## Relations
+  
+  ![er](schema.svg)
```

### diff-mysql-sort

Arguments: `diff my://root:mypass@localhost:33308/testdb -c testdata/test_tbls.yml --sort sample/mysql`

at stdout (lines added), line 1, length 11891 expected, 12297 got

stdout:

```diff
+ diff 'sample/mysql/README.md' 'tbls doc my://root:*****@localhost:33308/testdb'
+ --- sample/mysql/README.md
+ +++ tbls doc my://root:*****@localhost:33308/testdb
+ @@ -29,6 +29,8 @@
+  | ---- | ------- | ------- | ---- |
+  | CustomerLevel | varchar | credit decimal | FUNCTION |
+  | GetAllComments |  |  | PROCEDURE |
+ +| fn1 | int | a int | FUNCTION |
+ +| proc1 |  | a int; b varchar | PROCEDURE |
+  
+  ## Relations
+  
  diff 'sample/mysql/CamelizeTable.md' 'my://root:*****@localhost:33308/testdb CamelizeTable'
  --- sample/mysql/CamelizeTable.md
  +++ my://root:*****@localhost:33308/testdb CamelizeTable
  ⋮
```

### diff-mysql

Arguments: `diff my://root:mypass@localhost:33308/testdb -c testdata/test_tbls.yml sample/mysql`

at status (0→1)

status:

```diff
expected exit code 0, got exit code 1
```

at stdout (lines added), line 1, length 0 expected, 406 got

stdout:

```diff
+ diff 'sample/mysql/README.md' 'tbls doc my://root:*****@localhost:33308/testdb'
+ --- sample/mysql/README.md
+ +++ tbls doc my://root:*****@localhost:33308/testdb
+ @@ -29,6 +29,8 @@
+  | ---- | ------- | ------- | ---- |
+  | CustomerLevel | varchar | credit decimal | FUNCTION |
+  | GetAllComments |  |  | PROCEDURE |
+ +| fn1 | int | a int | FUNCTION |
+ +| proc1 |  | a int; b varchar | PROCEDURE |
+  
+  ## Relations
+  
```

### diff-mysql56

Arguments: `diff my://root:mypass@localhost:33306/testdb -c testdata/test_tbls.yml sample/mysql56`

at status (0→1)

status:

```diff
expected exit code 0, got exit code 1
```

at stdout (lines added), line 1, length 0 expected, 552 got

stdout:

```diff
+ diff 'sample/mysql56/README.md' 'tbls doc my://root:*****@localhost:33306/testdb'
+ --- sample/mysql56/README.md
+ +++ tbls doc my://root:*****@localhost:33306/testdb
+ @@ -22,6 +22,13 @@
+  | [user_options](user_options.md) | 4 | User options table | BASE TABLE |  |
+  | [users](users.md) | 6 | Users table | BASE TABLE |  |
+  
+ +## Stored procedures and functions
+ +
+ +| Name | ReturnType | Arguments | Type |
+ +| ---- | ------- | ------- | ---- |
+ +| fn1 | int | a int | FUNCTION |
+ +| proc1 |  | a int; b varchar | PROCEDURE |
+ +
+  ## Relations
+  
+  ![er](schema.svg)
```

### diff-number

Arguments: `diff my://root:mypass@localhost:33308/testdb -c testdata/number_test_tbls.yml sample/number`

at status (0→1)

status:

```diff
expected exit code 0, got exit code 1
```

at stdout (lines added), line 1, length 0 expected, 428 got

stdout:

```diff
+ diff 'sample/number/README.md' 'tbls doc my://root:*****@localhost:33308/testdb'
+ --- sample/number/README.md
+ +++ tbls doc my://root:*****@localhost:33308/testdb
+ @@ -29,6 +29,8 @@
+  | - | ---- | ------- | ------- | ---- |
+  | 1 | CustomerLevel | varchar | credit decimal | FUNCTION |
+  | 2 | GetAllComments |  |  | PROCEDURE |
+ +| 3 | fn1 | int | a int | FUNCTION |
+ +| 4 | proc1 |  | a int; b varchar | PROCEDURE |
+  
+  ## Relations
+  
```

### diff-viewpoints

Arguments: `diff my://root:mypass@localhost:33308/testdb -c testdata/test_tbls_viewpoints.yml sample/viewpoints`

at status (0→1)

status:

```diff
expected exit code 0, got exit code 1
```

at stdout (lines added), line 1, length 0 expected, 416 got

stdout:

```diff
+ diff 'sample/viewpoints/README.md' 'tbls doc my://root:*****@localhost:33308/testdb'
+ --- sample/viewpoints/README.md
+ +++ tbls doc my://root:*****@localhost:33308/testdb
+ @@ -38,6 +38,8 @@
+  | ---- | ------- | ------- | ---- |
+  | CustomerLevel | varchar | credit decimal | FUNCTION |
+  | GetAllComments |  |  | PROCEDURE |
+ +| fn1 | int | a int | FUNCTION |
+ +| proc1 |  | a int; b varchar | PROCEDURE |
+  
+  ## Relations
+  
```

### doc-detect-relations-singular

Arguments: `doc my://root:mypass@localhost:33308/relations_singular -c testdata/test_tbls_detect_relations_singular.yml -f out/detect_relations_singular`

at file out/detect_relations_singular/README.md (lines added), line 31, length 1097 expected, 1174 got

file out/detect_relations_singular/README.md:

```diff
  ⋮
  | ---- | ------- | ------- | ---- |
  | CustomerLevel | varchar | credit decimal | FUNCTION |
  | GetAllComments |  |  | PROCEDURE |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
  
  ## Relations
  
  ⋮
```

at file out/detect_relations_singular/schema.json $.functions (length), length 2 expected, 4 got

file out/detect_relations_singular/schema.json:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### doc-detect-relations

Arguments: `doc my://root:mypass@localhost:33308/relations -c testdata/test_tbls_detect_relations.yml -f out/detect_relations`

at file out/detect_relations/README.md (lines added), line 32, length 1167 expected, 1244 got

file out/detect_relations/README.md:

```diff
  ⋮
  | ---- | ------- | ------- | ---- |
  | CustomerLevel | varchar | credit decimal | FUNCTION |
  | GetAllComments |  |  | PROCEDURE |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
  
  ## Relations
  
  ⋮
```

at file out/detect_relations/schema.json $.functions (length), length 2 expected, 4 got

file out/detect_relations/schema.json:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### doc-dict

Arguments: `doc my://root:mypass@localhost:33308/testdb -c testdata/dict_test_tbls.yml -f out/dict`

at file out/dict/README.md, line 20, column 46, char 2355: expected "… Arguments      ⟨|⟩ タイプ    |", got "… Arguments      ⟨ ⟩ | タイプ    |"

file out/dict/README.md:

```diff
  ⋮
  
  ## Stored procedures and functions
  
- | 名前           | ReturnType | Arguments      | タイプ    |
- | -------------- | ---------- | -------------- | --------- |
- | CustomerLevel  | varchar    | credit decimal | FUNCTION  |
- | GetAllComments |            |                | PROCEDURE |
+ | 名前           | ReturnType | Arguments        | タイプ    |
+ | -------------- | ---------- | ---------------- | --------- |
+ | CustomerLevel  | varchar    | credit decimal   | FUNCTION  |
+ | GetAllComments |            |                  | PROCEDURE |
+ | fn1            | int        | a int            | FUNCTION  |
+ | proc1          |            | a int; b varchar | PROCEDURE |
  
  ## ER図
  
  ⋮
```

at file out/dict/schema.json $.functions (length), length 2 expected, 4 got

file out/dict/schema.json:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### doc-env-mysql56

Arguments: `doc -c testdata/test_tbls.yml -f`

at file out/env_mysql56/README.md (lines added), line 25, length 896 expected, 1087 got

file out/env_mysql56/README.md:

```diff
  ⋮
  | [user_options](user_options.md) | 4 | User options table | BASE TABLE |  |
  | [users](users.md) | 6 | Users table | BASE TABLE |  |
  
+ ## Stored procedures and functions
+ 
+ | Name | ReturnType | Arguments | Type |
+ | ---- | ------- | ------- | ---- |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
+ 
  ## Relations
  
  ![er](schema.svg)
  ⋮
```

at file out/env_mysql56/schema.json $.functions (extra key)

file out/env_mysql56/schema.json:

```diff
  ⋮
        "virtual": true
      }
    ],
+   "functions": [
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
+     }
+   ],
    "driver": {
      "name": "mysql",
      "database_version": "5.6.51",
  ⋮
```

### doc-exclude

Arguments: `doc my://root:mypass@localhost:33308/testdb -c testdata/exclude_test_tbls.yml -f out/exclude`

at file out/exclude/README.md (lines added), line 22, length 994 expected, 1071 got

file out/exclude/README.md:

```diff
  ⋮
  | ---- | ------- | ------- | ---- |
  | CustomerLevel | varchar | credit decimal | FUNCTION |
  | GetAllComments |  |  | PROCEDURE |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
  
  ## Relations
  
  ⋮
```

at file out/exclude/schema.json $.functions (length), length 2 expected, 4 got

file out/exclude/schema.json:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### doc-font

Arguments: `doc my://root:mypass@localhost:33308/testdb -c testdata/font_test_tbls.yml -f out/font`

at file out/font/README.md (lines added), line 28, length 1118 expected, 1195 got

file out/font/README.md:

```diff
  ⋮
  | ---- | ------- | ------- | ---- |
  | CustomerLevel | varchar | credit decimal | FUNCTION |
  | GetAllComments |  |  | PROCEDURE |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
  
  ## Relations
  
  ⋮
```

at file out/font/schema.json $.functions (length), length 2 expected, 4 got

file out/font/schema.json:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### doc-hide-not-related-column

Arguments: `doc my://root:mypass@localhost:33308/testdb -c testdata/test_tbls_hide_not_related_column.yml -f out/hide_not_related_column`

at file out/hide_not_related_column/README.md (lines added), line 32, length 1238 expected, 1315 got

file out/hide_not_related_column/README.md:

```diff
  ⋮
  | ---- | ------- | ------- | ---- |
  | CustomerLevel | varchar | credit decimal | FUNCTION |
  | GetAllComments |  |  | PROCEDURE |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
  
  ## Relations
  
  ⋮
```

at file out/hide_not_related_column/schema.json $.functions (length), length 2 expected, 4 got

file out/hide_not_related_column/schema.json:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### doc-hide

Arguments: `doc my://root:mypass@localhost:33308/testdb -c testdata/hide_test_tbls.yml -f out/hide`

at file out/hide/README.md (lines added), line 28, length 1210 expected, 1287 got

file out/hide/README.md:

```diff
  ⋮
  | ---- | ------- | ------- | ---- |
  | CustomerLevel | varchar | credit decimal | FUNCTION |
  | GetAllComments |  |  | PROCEDURE |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
  
  ## Relations
  
  ⋮
```

at file out/hide/schema.json $.functions (length), length 2 expected, 4 got

file out/hide/schema.json:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### doc-mariadb

Arguments: `doc maria://root:mypass@localhost:33309/testdb -c testdata/test_tbls.yml -f out/mariadb`

at file out/mariadb/README.md (lines added), line 26, length 973 expected, 1164 got

file out/mariadb/README.md:

```diff
  ⋮
  | [users](users.md) | 6 | Users table | BASE TABLE |  |
  | [user_options](user_options.md) | 4 | User options table | BASE TABLE |  |
  
+ ## Stored procedures and functions
+ 
+ | Name | ReturnType | Arguments | Type |
+ | ---- | ------- | ------- | ---- |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
+ 
  ## Relations
  
  ![er](schema.svg)
  ⋮
```

at file out/mariadb/schema.json $.functions (extra key)

file out/mariadb/schema.json:

```diff
  ⋮
        "virtual": true
      }
    ],
+   "functions": [
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
+     }
+   ],
    "driver": {
      "name": "mariadb",
      "database_version": "10.5.29-MariaDB-ubu2004",
  ⋮
```

### doc-mermaid

Arguments: `doc my://root:mypass@localhost:33308/testdb -c testdata/test_tbls.yml -t mermaid -f out/mermaid`

at file out/mermaid/README.md (lines added), line 32, length 3129 expected, 3206 got

file out/mermaid/README.md:

```diff
  ⋮
  | ---- | ------- | ------- | ---- |
  | CustomerLevel | varchar | credit decimal | FUNCTION |
  | GetAllComments |  |  | PROCEDURE |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
  
  ## Relations
  
  ⋮
```

at file out/mermaid/schema.json $.functions (length), length 2 expected, 4 got

file out/mermaid/schema.json:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### doc-mysql

Arguments: `doc my://root:mypass@localhost:33308/testdb -c testdata/test_tbls.yml -f out/mysql`

at file out/mysql/README.md (lines added), line 32, length 1238 expected, 1315 got

file out/mysql/README.md:

```diff
  ⋮
  | ---- | ------- | ------- | ---- |
  | CustomerLevel | varchar | credit decimal | FUNCTION |
  | GetAllComments |  |  | PROCEDURE |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
  
  ## Relations
  
  ⋮
```

at file out/mysql/schema.json $.functions (length), length 2 expected, 4 got

file out/mysql/schema.json:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### doc-mysql56

Arguments: `doc my://root:mypass@localhost:33306/testdb -c testdata/test_tbls.yml -f out/mysql56`

at file out/mysql56/README.md (lines added), line 25, length 896 expected, 1087 got

file out/mysql56/README.md:

```diff
  ⋮
  | [user_options](user_options.md) | 4 | User options table | BASE TABLE |  |
  | [users](users.md) | 6 | Users table | BASE TABLE |  |
  
+ ## Stored procedures and functions
+ 
+ | Name | ReturnType | Arguments | Type |
+ | ---- | ------- | ------- | ---- |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
+ 
  ## Relations
  
  ![er](schema.svg)
  ⋮
```

at file out/mysql56/schema.json $.functions (extra key)

file out/mysql56/schema.json:

```diff
  ⋮
        "virtual": true
      }
    ],
+   "functions": [
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
+     }
+   ],
    "driver": {
      "name": "mysql",
      "database_version": "5.6.51",
  ⋮
```

### doc-number

Arguments: `doc my://root:mypass@localhost:33308/testdb -c testdata/number_test_tbls.yml -f out/number`

at file out/number/README.md (lines added), line 32, length 1303 expected, 1388 got

file out/number/README.md:

```diff
  ⋮
  | - | ---- | ------- | ------- | ---- |
  | 1 | CustomerLevel | varchar | credit decimal | FUNCTION |
  | 2 | GetAllComments |  |  | PROCEDURE |
+ | 3 | fn1 | int | a int | FUNCTION |
+ | 4 | proc1 |  | a int; b varchar | PROCEDURE |
  
  ## Relations
  
  ⋮
```

at file out/number/schema.json $.functions (length), length 2 expected, 4 got

file out/number/schema.json:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### doc-png

Arguments: `doc my://root:mypass@localhost:33308/testdb -c testdata/test_tbls.yml -t png -f out/png`

at file out/png/README.md (lines added), line 32, length 1238 expected, 1315 got

file out/png/README.md:

```diff
  ⋮
  | ---- | ------- | ------- | ---- |
  | CustomerLevel | varchar | credit decimal | FUNCTION |
  | GetAllComments |  |  | PROCEDURE |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
  
  ## Relations
  
  ⋮
```

at file out/png/schema.json $.functions (length), length 2 expected, 4 got

file out/png/schema.json:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### doc-viewpoints

Arguments: `doc my://root:mypass@localhost:33308/testdb -c testdata/test_tbls_viewpoints.yml -f out/viewpoints`

at file out/viewpoints/README.md (lines added), line 41, length 1612 expected, 1689 got

file out/viewpoints/README.md:

```diff
  ⋮
  | ---- | ------- | ------- | ---- |
  | CustomerLevel | varchar | credit decimal | FUNCTION |
  | GetAllComments |  |  | PROCEDURE |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
  
  ## Relations
  
  ⋮
```

at file out/viewpoints/schema.json $.functions (length), length 2 expected, 4 got

file out/viewpoints/schema.json:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### out-detect-relations-json

Arguments: `out my://root:mypass@localhost:33308/relations -c testdata/test_tbls_detect_relations.yml -t json`

at stdout $.functions (length), length 2 expected, 4 got

stdout:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### out-detect-relations-md

Arguments: `out my://root:mypass@localhost:33308/relations -c testdata/test_tbls_detect_relations.yml -t md`

at stdout (lines added), line 32, length 1134 expected, 1211 got

stdout:

```diff
  ⋮
  | ---- | ------- | ------- | ---- |
  | CustomerLevel | varchar | credit decimal | FUNCTION |
  | GetAllComments |  |  | PROCEDURE |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
  
  ---
  
  ⋮
```

### out-detect-relations-singular-json

Arguments: `out my://root:mypass@localhost:33308/relations_singular -c testdata/test_tbls_detect_relations_singular.yml -t json`

at stdout $.functions (length), length 2 expected, 4 got

stdout:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### out-detect-relations-singular-md

Arguments: `out my://root:mypass@localhost:33308/relations_singular -c testdata/test_tbls_detect_relations_singular.yml -t md`

at stdout (lines added), line 31, length 1064 expected, 1141 got

stdout:

```diff
  ⋮
  | ---- | ------- | ------- | ---- |
  | CustomerLevel | varchar | credit decimal | FUNCTION |
  | GetAllComments |  |  | PROCEDURE |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
  
  ---
  
  ⋮
```

### out-mariadb-json

Arguments: `out maria://root:mypass@localhost:33309/testdb -c testdata/test_tbls.yml -t json`

at stdout $.functions (extra key)

stdout:

```diff
  ⋮
        "virtual": true
      }
    ],
+   "functions": [
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
+     }
+   ],
    "driver": {
      "name": "mariadb",
      "database_version": "10.5.29-MariaDB-ubu2004",
  ⋮
```

### out-mariadb-md

Arguments: `out maria://root:mypass@localhost:33309/testdb -c testdata/test_tbls.yml -t md`

at stdout (lines added), line 26, length 940 expected, 1131 got

stdout:

```diff
  ⋮
  | [users](users.md) | 6 | Users table | BASE TABLE |  |
  | [user_options](user_options.md) | 4 | User options table | BASE TABLE |  |
  
+ ## Stored procedures and functions
+ 
+ | Name | ReturnType | Arguments | Type |
+ | ---- | ------- | ------- | ---- |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
+ 
  ---
  
  > Generated by [tbls](https://github.com/k1LoW/tbls)
```

### out-mysql-json

Arguments: `out my://root:mypass@localhost:33308/testdb -c testdata/test_tbls.yml -t json`

at stdout $.functions (length), length 2 expected, 4 got

stdout:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### out-mysql-label

Arguments: `out my://root:mypass@localhost:33308/testdb -c testdata/test_tbls.yml -t json --label green`

at stdout $.functions (length), length 2 expected, 4 got

stdout:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### out-mysql-md

Arguments: `out my://root:mypass@localhost:33308/testdb -c testdata/test_tbls.yml -t md`

at stdout (lines added), line 32, length 1205 expected, 1282 got

stdout:

```diff
  ⋮
  | ---- | ------- | ------- | ---- |
  | CustomerLevel | varchar | credit decimal | FUNCTION |
  | GetAllComments |  |  | PROCEDURE |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
  
  ---
  
  ⋮
```

### out-mysql-sort-json

Arguments: `out my://root:mypass@localhost:33308/testdb -c testdata/test_tbls.yml -t json --sort`

at stdout $.functions (length), length 2 expected, 4 got

stdout:

```diff
  ⋮
        "return_type": "",
        "arguments": "",
        "type": "PROCEDURE"
+     },
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
      }
    ],
    "driver": {
  ⋮
```

### out-mysql56-json

Arguments: `out my://root:mypass@localhost:33306/testdb -c testdata/test_tbls.yml -t json`

at stdout $.functions (extra key)

stdout:

```diff
  ⋮
        "virtual": true
      }
    ],
+   "functions": [
+     {
+       "name": "fn1",
+       "return_type": "int",
+       "arguments": "a int",
+       "type": "FUNCTION"
+     },
+     {
+       "name": "proc1",
+       "return_type": "",
+       "arguments": "a int; b varchar",
+       "type": "PROCEDURE"
+     }
+   ],
    "driver": {
      "name": "mysql",
      "database_version": "5.6.51",
  ⋮
```

### out-mysql56-md

Arguments: `out my://root:mypass@localhost:33306/testdb -c testdata/test_tbls.yml -t md`

at stdout (lines added), line 25, length 863 expected, 1054 got

stdout:

```diff
  ⋮
  | [user_options](user_options.md) | 4 | User options table | BASE TABLE |  |
  | [users](users.md) | 6 | Users table | BASE TABLE |  |
  
+ ## Stored procedures and functions
+ 
+ | Name | ReturnType | Arguments | Type |
+ | ---- | ------- | ------- | ---- |
+ | fn1 | int | a int | FUNCTION |
+ | proc1 |  | a int; b varchar | PROCEDURE |
+ 
  ---
  
  > Generated by [tbls](https://github.com/k1LoW/tbls)
```
