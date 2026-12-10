CREATE TABLE "hyphen-users" (id INTEGER PRIMARY KEY, "user id" INT);
CREATE TABLE posts (id INTEGER PRIMARY KEY, user_id INT REFERENCES "hyphen-users" (id));
