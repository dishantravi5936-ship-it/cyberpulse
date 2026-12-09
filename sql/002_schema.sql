-- CyberPulse Phase 02: Core Dimensional & Operational Schema (PostgreSQL 18)
-- All timestamps are stored in UTC (TIMESTAMPTZ).
-- Vulnerability records (CISA KEV) are strictly separated from Threat Indicators (IOCs).

CREATE TABLE IF NOT EXISTS dim_date (
    date_key        INTEGER PRIMARY KEY, -- YYYYMMDD
    full_date       DATE NOT NULL UNIQUE,
    year_num        SMALLINT NOT NULL,
    quarter_num     SMALLINT NOT NULL,
    month_num       SMALLINT NOT NULL,
    month_name      TEXT NOT NULL,
    day_of_month    SMALLINT NOT NULL,
    day_of_week     SMALLINT NOT NULL,
    iso_week        SMALLINT NOT NULL
);

CREATE TABLE IF NOT EXISTS dim_source (
    source_id               SMALLSERIAL PRIMARY KEY,
    source_code             TEXT NOT NULL UNIQUE, -- 'cisa_kev', 'urlhaus', 'threatfox'
    source_name             TEXT NOT NULL,
    base_url                TEXT NOT NULL,
    license_summary         TEXT NOT NULL,
    poll_interval_seconds   INTEGER NOT NULL CHECK (poll_interval_seconds > 0)
);

CREATE TABLE IF NOT EXISTS dim_indicator_type (
    indicator_type_id   SMALLSERIAL PRIMARY KEY,
    type_code           TEXT NOT NULL UNIQUE, -- 'url', 'domain', 'ip', 'ip_port', 'sha256', 'md5', 'sha1'
    description         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dim_threat_category (
    threat_category_id  SMALLSERIAL PRIMARY KEY,
    category_code       TEXT NOT NULL UNIQUE, -- e.g. 'malware_download', 'botnet_cc', 'payload_delivery', 'unknown'
    description         TEXT NOT NULL
);

CREATE TABLE IF NOT EXISTS dim_malware_family (
    malware_family_id   BIGSERIAL PRIMARY KEY,
    canonical_name      TEXT NOT NULL UNIQUE, -- lowercase normalized key or 'unknown'
    printable_name      TEXT NOT NULL,
    malpedia_key        TEXT
);

CREATE TABLE IF NOT EXISTS dim_geo_asn (
    geo_asn_id      BIGSERIAL PRIMARY KEY,
    ip_address      INET UNIQUE, -- NULL allowed only for the sentinel 'Unknown' row
    is_unknown      BOOLEAN NOT NULL DEFAULT FALSE,
    country_iso     CHAR(2) NOT NULL DEFAULT 'XX',
    country_name    TEXT NOT NULL DEFAULT 'Unknown',
    city_name       TEXT NOT NULL DEFAULT 'Unknown',
    latitude        DOUBLE PRECISION,
    longitude       DOUBLE PRECISION,
    asn_number      INTEGER,
    asn_org         TEXT NOT NULL DEFAULT 'Unknown',
    geo_source      TEXT NOT NULL DEFAULT 'unavailable',
    db_version      TEXT NOT NULL DEFAULT 'unknown',
    resolved_at_utc TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Seed sentinel Unknown geography row (id = 1 if empty)
INSERT INTO dim_geo_asn (ip_address, is_unknown, country_iso, country_name, city_name, asn_org, geo_source, db_version)
SELECT NULL, TRUE, 'XX', 'Unknown', 'Unknown', 'Unknown', 'none', 'none'
WHERE NOT EXISTS (SELECT 1 FROM dim_geo_asn WHERE is_unknown = TRUE);

CREATE TABLE IF NOT EXISTS dim_indicator (
    indicator_id        BIGSERIAL PRIMARY KEY,
    indicator_type_id   SMALLINT NOT NULL REFERENCES dim_indicator_type(indicator_type_id),
    normalized_value    TEXT NOT NULL,
    defanged_value      TEXT NOT NULL,
    geo_asn_id          BIGINT REFERENCES dim_geo_asn(geo_asn_id),
    first_seen_utc      TIMESTAMPTZ NOT NULL,
    last_seen_utc       TIMESTAMPTZ NOT NULL,
    created_at_utc      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc      TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_dim_indicator_type_value UNIQUE (indicator_type_id, normalized_value)
);

CREATE TABLE IF NOT EXISTS etl_collection_run (
    run_id              BIGSERIAL PRIMARY KEY,
    source_id           SMALLINT NOT NULL REFERENCES dim_source(source_id),
    started_at_utc      TIMESTAMPTZ NOT NULL,
    finished_at_utc     TIMESTAMPTZ,
    status              TEXT NOT NULL CHECK (status IN ('running', 'success', 'partial', 'failed')),
    records_received    INTEGER NOT NULL DEFAULT 0,
    records_inserted    INTEGER NOT NULL DEFAULT 0,
    records_updated     INTEGER NOT NULL DEFAULT 0,
    records_rejected    INTEGER NOT NULL DEFAULT 0,
    duration_ms         INTEGER,
    error_message       TEXT
);

CREATE TABLE IF NOT EXISTS stg_source_indicator_record (
    source_record_id        BIGSERIAL PRIMARY KEY,
    source_id               SMALLINT NOT NULL REFERENCES dim_source(source_id),
    external_record_id      TEXT NOT NULL,
    indicator_id            BIGINT NOT NULL REFERENCES dim_indicator(indicator_id),
    threat_category_id      SMALLINT NOT NULL REFERENCES dim_threat_category(threat_category_id),
    malware_family_id       BIGINT NOT NULL REFERENCES dim_malware_family(malware_family_id),
    confidence_level        SMALLINT CHECK (confidence_level BETWEEN 0 AND 100),
    tags                    TEXT[] NOT NULL DEFAULT '{}',
    source_reported_at_utc  TIMESTAMPTZ,
    source_last_seen_utc    TIMESTAMPTZ,
    source_reference_url    TEXT,
    first_collected_at_utc  TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    last_collected_at_utc   TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_source_external_record UNIQUE (source_id, external_record_id)
);

-- Grain: 1 observation of 1 source-specific indicator record within 1 collection run
CREATE TABLE IF NOT EXISTS fact_indicator_observation (
    observation_id      BIGSERIAL PRIMARY KEY,
    run_id              BIGINT NOT NULL REFERENCES etl_collection_run(run_id),
    source_record_id    BIGINT NOT NULL REFERENCES stg_source_indicator_record(source_record_id),
    indicator_id        BIGINT NOT NULL REFERENCES dim_indicator(indicator_id),
    date_key            INTEGER NOT NULL REFERENCES dim_date(date_key),
    observed_at_utc     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_obs_run_record UNIQUE (run_id, source_record_id)
);

-- Grain: 1 status snapshot of 1 source-specific indicator record captured during 1 collection run
CREATE TABLE IF NOT EXISTS fact_indicator_status_snapshot (
    snapshot_id         BIGSERIAL PRIMARY KEY,
    run_id              BIGINT NOT NULL REFERENCES etl_collection_run(run_id),
    source_record_id    BIGINT NOT NULL REFERENCES stg_source_indicator_record(source_record_id),
    indicator_id        BIGINT NOT NULL REFERENCES dim_indicator(indicator_id),
    date_key            INTEGER NOT NULL REFERENCES dim_date(date_key),
    url_status          TEXT NOT NULL CHECK (url_status IN ('online', 'offline', 'unknown')),
    captured_at_utc     TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    CONSTRAINT uq_snap_run_record UNIQUE (run_id, source_record_id)
);

-- Strictly separated from IOCs: CISA Known Exploited Vulnerabilities (CVEs)
CREATE TABLE IF NOT EXISTS dim_exploited_vulnerability (
    cve_id                          TEXT PRIMARY KEY,
    source_id                       SMALLINT NOT NULL REFERENCES dim_source(source_id),
    vendor_project                  TEXT NOT NULL,
    product                         TEXT NOT NULL,
    vulnerability_name              TEXT NOT NULL,
    date_added                      DATE NOT NULL,
    due_date                        DATE,
    known_ransomware_campaign_use   TEXT NOT NULL DEFAULT 'Unknown',
    short_description               TEXT,
    required_action                 TEXT,
    cwes                            TEXT[] NOT NULL DEFAULT '{}',
    last_run_id                     BIGINT REFERENCES etl_collection_run(run_id),
    first_collected_at_utc          TIMESTAMPTZ NOT NULL DEFAULT NOW(),
    updated_at_utc                  TIMESTAMPTZ NOT NULL DEFAULT NOW()
);

-- Seed reference dimensions
INSERT INTO dim_source (source_code, source_name, base_url, license_summary, poll_interval_seconds)
VALUES
    ('cisa_kev', 'CISA Known Exploited Vulnerabilities', 'https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json', 'US Gov Public Domain', 21600),
    ('urlhaus', 'abuse.ch URLhaus', 'https://urlhaus-api.abuse.ch/v1/', 'abuse.ch Fair-Use (Auth-Key)', 300),
    ('threatfox', 'abuse.ch ThreatFox', 'https://threatfox-api.abuse.ch/api/v1/', 'abuse.ch Fair-Use (Auth-Key)', 900)
ON CONFLICT (source_code) DO NOTHING;

INSERT INTO dim_indicator_type (type_code, description)
VALUES
    ('url', 'Malicious URL (defanged in display)'),
    ('domain', 'Domain or hostname'),
    ('ip', 'IPv4 or IPv6 address'),
    ('ip_port', 'IP:Port socket indicator'),
    ('sha256', 'SHA-256 file hash'),
    ('md5', 'MD5 file hash'),
    ('sha1', 'SHA-1 file hash')
ON CONFLICT (type_code) DO NOTHING;

INSERT INTO dim_threat_category (category_code, description)
VALUES
    ('unknown', 'Unspecified or unknown threat category'),
    ('malware_download', 'Malware payload distribution URL'),
    ('botnet_cc', 'Botnet Command & Control infrastructure'),
    ('payload_delivery', 'Payload delivery indicator'),
    ('c2_server', 'Command & Control server')
ON CONFLICT (category_code) DO NOTHING;

INSERT INTO dim_malware_family (canonical_name, printable_name, malpedia_key)
VALUES ('unknown', 'Unknown', NULL)
ON CONFLICT (canonical_name) DO NOTHING;
