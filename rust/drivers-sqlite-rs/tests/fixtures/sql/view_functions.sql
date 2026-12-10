CREATE TABLE n (id INTEGER PRIMARY KEY, x REAL, doc TEXT);
CREATE VIEW j AS SELECT json_extract(doc, '$.a') AS a, json_object('k', x) AS o, jsonb(doc) AS b FROM n;
CREATE VIEW m AS SELECT abs(x) AS ax, round(x, 2) AS r, printf('%.2f', x) AS p, unixepoch() AS u FROM n;
