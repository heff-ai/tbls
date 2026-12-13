# users

## Description

<details>
<summary><strong>Table Definition</strong></summary>

```sql
CREATE TABLE users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT UNIQUE NOT NULL CHECK(length(username) > 4),
  password TEXT NOT NULL,
  email TEXT UNIQUE NOT NULL,
  created NUMERIC NOT NULL,
  updated NUMERIC
)
```

</details>

## Columns

| Name     | Type    | Default | Nullable | Children                                                                                                                                                                                                                             | Parents | Comment | Labels               |
| -------- | ------- | ------- | -------- | ------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------ | ------- | ------- | -------------------- |
| id       | INTEGER |         | true     | [user_options](https://example.com/buser_options.md) [posts](https://example.com/bposts.md) [comments](https://example.com/bcomments.md) [comment_stars](https://example.com/bcomment_stars.md) [logs](https://example.com/blogs.md) |         |         |                      |
| username | TEXT    |         | false    |                                                                                                                                                                                                                                      |         |         |                      |
| password | TEXT    |         | false    |                                                                                                                                                                                                                                      |         |         | `secure` `encrypted` |
| email    | TEXT    |         | false    |                                                                                                                                                                                                                                      |         |         | `secure`             |
| created  | NUMERIC |         | false    |                                                                                                                                                                                                                                      |         |         |                      |
| updated  | NUMERIC |         | true     |                                                                                                                                                                                                                                      |         |         |                      |

## Constraints

| Name                     | Type        | Definition                  |
| ------------------------ | ----------- | --------------------------- |
| id                       | PRIMARY KEY | PRIMARY KEY (id)            |
| sqlite_autoindex_users_2 | UNIQUE      | UNIQUE (email)              |
| sqlite_autoindex_users_1 | UNIQUE      | UNIQUE (username)           |
| -                        | CHECK       | CHECK(length(username) > 4) |

## Indexes

| Name                     | Definition                                                |
| ------------------------ | --------------------------------------------------------- |
| users_username_key       | CREATE UNIQUE INDEX users_username_key ON users(username) |
| sqlite_autoindex_users_2 | UNIQUE (email)                                            |
| sqlite_autoindex_users_1 | UNIQUE (username)                                         |

## Relations

```mermaid
erDiagram

"user_options" |o--o| "users" : "FOREIGN KEY (user_id) REFERENCES users (id) ON UPDATE NO ACTION ON DELETE CASCADE MATCH NONE"
"posts" }o--|| "users" : "FOREIGN KEY (user_id) REFERENCES users (id) ON UPDATE NO ACTION ON DELETE CASCADE MATCH NONE"
"comments" }o--|| "users" : "FOREIGN KEY (user_id) REFERENCES users (id) ON UPDATE NO ACTION ON DELETE NO ACTION MATCH NONE"
"comment_stars" }o--|| "users" : "FOREIGN KEY (comment_user_id) REFERENCES users (id) ON UPDATE NO ACTION ON DELETE NO ACTION MATCH NONE"
"logs" }o--|| "users" : "logs->users"

"users" {
  INTEGER id
  TEXT username
  TEXT password
  TEXT email
  NUMERIC created
  NUMERIC updated
}
"user_options" {
  INTEGER user_id FK
  INTEGER show_email
  NUMERIC created
  NUMERIC updated
}
"posts" {
  INTEGER id
  INTEGER user_id FK
  TEXT title
  TEXT body
  NUMERIC created
  NUMERIC updated
}
"comments" {
  INTEGER id
  INTEGER post_id FK
  INTEGER user_id FK
  TEXT comment
  NUMERIC created
  NUMERIC updated
}
"comment_stars" {
  INTEGER id
  INTEGER user_id
  INTEGER comment_post_id FK
  INTEGER comment_user_id FK
  NUMERIC created
  NUMERIC updated
}
"logs" {
  INTEGER id
  INTEGER user_id
  INTEGER post_id
  INTEGER comment_id
  INTEGER comment_star_id
  TEXT payload
  NUMERIC created
}
```

---

> Generated by [tbls](https://github.com/k1LoW/tbls)
