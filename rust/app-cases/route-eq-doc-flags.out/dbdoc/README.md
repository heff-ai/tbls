# testdb.sqlite3

## Description

Sample database document.

## Labels

`sample` `tbls`

## Tables

| Name                                                           | Columns | Comment                      | Type          | Labels               |
| -------------------------------------------------------------- | ------- | ---------------------------- | ------------- | -------------------- |
| [users](https://example.com/busers.md)                         | 6       |                              | table         |                      |
| [user_options](https://example.com/buser_options.md)           | 4       |                              | table         |                      |
| [posts](https://example.com/bposts.md)                         | 6       |                              | table         | `green` `red` `blue` |
| [comments](https://example.com/bcomments.md)                   | 6       |                              | table         |                      |
| [comment_stars](https://example.com/bcomment_stars.md)         | 6       |                              | table         |                      |
| [logs](https://example.com/blogs.md)                           | 7       |                              | table         |                      |
| [post_comments](https://example.com/bpost_comments.md)         | 7       | post and comments View table | view          |                      |
| [CamelizeTable](https://example.com/bCamelizeTable.md)         | 2       |                              | table         |                      |
| [hyphen-table](https://example.com/bhyphen-table.md)           | 3       |                              | table         |                      |
| [check_constraints](https://example.com/bcheck_constraints.md) | 6       |                              | table         |                      |
| [syslog](https://example.com/bsyslog.md)                       | 1       |                              | virtual table |                      |
| [access_log](https://example.com/baccess_log.md)               | 1       |                              | virtual table |                      |
| [search_posts](https://example.com/bsearch_posts.md)           | 2       |                              | virtual table |                      |
| [search_comments](https://example.com/bsearch_comments.md)     | 1       |                              | virtual table |                      |
| [search_logs](https://example.com/bsearch_logs.md)             | 1       |                              | virtual table |                      |
| [search_users](https://example.com/bsearch_users.md)           | 2       |                              | virtual table |                      |

## Relations

```mermaid
erDiagram

"user_options" |o--o| "users" : "FOREIGN KEY (user_id) REFERENCES users (id) ON UPDATE NO ACTION ON DELETE CASCADE MATCH NONE"
"posts" }o--|| "users" : "FOREIGN KEY (user_id) REFERENCES users (id) ON UPDATE NO ACTION ON DELETE CASCADE MATCH NONE"
"comments" }o--|| "users" : "FOREIGN KEY (user_id) REFERENCES users (id) ON UPDATE NO ACTION ON DELETE NO ACTION MATCH NONE"
"comments" }o--|| "posts" : "FOREIGN KEY (post_id) REFERENCES posts (id) ON UPDATE NO ACTION ON DELETE NO ACTION MATCH NONE"
"comment_stars" }o--|| "users" : "FOREIGN KEY (comment_user_id) REFERENCES users (id) ON UPDATE NO ACTION ON DELETE NO ACTION MATCH NONE"
"comment_stars" }o--|| "comments" : "FOREIGN KEY (comment_post_id, comment_user_id) REFERENCES comments (post_id, user_id) ON UPDATE NO ACTION ON DELETE NO ACTION MATCH NONE"
"logs" }o--|| "users" : "logs->users"
"logs" }o--o| "posts" : "Additional Relation"
"logs" }o--o| "comments" : "Additional Relation"
"logs" ||--|| "comment_stars" : "Additional Relation"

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
"post_comments" {
  INTEGER id
  TEXT title
  TEXT post_user
  TEXT comment
  TEXT comment_user
  NUMERIC created
  NUMERIC updated
}
"CamelizeTable" {
  INTEGER id
  NUMERIC created
}
"hyphen-table" {
  INTEGER id
  TEXT hyphen-column
  NUMERIC created
}
"check_constraints" {
  INTEGER id
  TEXT col
  TEXT brackets
  TEXT checkcheck
  TEXT downcase
  TEXT nl
}
"syslog" {
   logs
}
"access_log" {
   logs
}
"search_posts" {
   title
   body
}
"search_comments" {
   comment
}
"search_logs" {
   payload
}
"search_users" {
   username
   email
}
```

---

> Generated by [tbls](https://github.com/k1LoW/tbls)
