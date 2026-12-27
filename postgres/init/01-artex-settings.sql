CREATE TABLE IF NOT EXISTS settings (
    key        TEXT PRIMARY KEY,
    value      TEXT NOT NULL,
    updated_at TIMESTAMPTZ NOT NULL DEFAULT now()
);

INSERT INTO settings (key, value) VALUES
    ('global_proxy', 'http://10.66.0.2:3128'),
    ('web_search_enabled', 'true'),
    ('web_search_backend', 'ddgs'),
    ('web_search_proxy', 'http://10.66.0.2:3128')
ON CONFLICT (key) DO UPDATE
    SET value = EXCLUDED.value, updated_at = now();
