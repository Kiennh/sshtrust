-- Optional connection address of a server (API 0.14.0).
--
-- hostname stays the host certificate principal (and what host_allow checks);
-- address is only where clients connect (IP, or a DNS name), '' = connect to
-- hostname. It is not a principal, so changing it revokes no host cert. The
-- CA validates the format (IP or DNS name, no port, no leading '-'); the
-- CHECK is only a length backstop.
ALTER TABLE servers
    ADD COLUMN address TEXT NOT NULL DEFAULT '' CHECK (length(address) <= 253);
