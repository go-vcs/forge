-- Who may push to a repository besides its owner, and which refs are
-- protected. Repositories themselves live on disk, outside the database
-- (<root>/<owner>/<name>.git), so these rows are keyed by the names.
CREATE TABLE collaborators (
    owner   TEXT    NOT NULL,
    repo    TEXT    NOT NULL,
    user_id INTEGER NOT NULL REFERENCES users(id),
    PRIMARY KEY (owner, repo, user_id)
) STRICT;

-- A pattern is a full ref name, or a prefix ending in "/*".
CREATE TABLE protected_refs (
    owner   TEXT NOT NULL,
    repo    TEXT NOT NULL,
    pattern TEXT NOT NULL CHECK (length(pattern) BETWEEN 6 AND 255),
    PRIMARY KEY (owner, repo, pattern)
) STRICT;
