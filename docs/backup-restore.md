# Native encrypted backup and restore

The Rust host-agent provides the maintenance commands `--backup` and
`--restore <archive.tar.gz.enc>`. Both use the paths and retention configured in
the configured agent file (by default `/etc/awg-panel/agent.conf`; the path
selected by `AGENT_CONFIG` is retained for backup and restore). The encryption key is read from
`BACKUP_KEY_FILE`; create it once with `openssl rand -hex 32` and protect it
from access by the panel account.

`--backup` takes a consistent SQLite online snapshot, runs
`PRAGMA integrity_check`, and archives it with the AWG interface configuration,
`agent.conf`, `panel.env`, Hysteria2 configuration and TLS certificate/key,
Telemt configuration, MTProxyL configuration, its sysctl drop-in, and regular
`*.conf` and `*.conf.disabled` peer drop-ins when those optional files exist.
The peer `.lock` file is excluded. OpenSSL encrypts the gzip tar archive with AES-256-CBC, PBKDF2 and
200,000 iterations, matching the Python backup format. The completed encrypted
file is mode `0600`, decrypted and checked before it is published, and older
matching archives are pruned according to `BACKUP_RETENTION`.

Example:

```sh
sudo /usr/local/bin/host-agent --backup
```

Restore validates the decrypted tar structure before writing anything. It
rejects absolute paths, parent traversal, duplicate members, links, special
files, unexpected paths and oversized members; the restored SQLite database
must pass `PRAGMA integrity_check`. Target files are staged beside their final
destinations, existing files are snapshotted for rollback, and restored peer
drop-ins replace the current `*.conf` and `*.conf.disabled` sets while preserving `.lock`. Restore maps
the database to `awg-panel:awg-panel`, Telemt configuration to `telemt:telemt`,
and host/engine configuration plus peer files to `root:root`. Restore stops
before writing if a required account or group is missing. It applies restrictive
modes (`0600`, or `0640` for Telemt configuration).

```sh
sudo /usr/local/bin/host-agent --restore /var/backups/awg-panel/<archive>.tar.gz.enc
```

Restore replaces the configured panel database, interface config, agent config,
panel environment, and engine configuration files contained in the selected
archive. The CLI refuses to proceed while any required unit is active. Stop the
panel, agent, peer-apply unit, backup timer/service, AWG, Hysteria2, and Telemt
first; stop MTProxyL/Zapret2 too when installed. Restore does not reload running
services.

```sh
sudo systemctl stop awg-panel.service
sudo systemctl stop awg-panel-peers.service awg-panel-agent.service
sudo systemctl stop awg-panel-backup.timer awg-panel-backup.service
sudo systemctl stop awg-quick@awg0.service hysteria-server.service telemt.service
sudo systemctl stop mtproxyl-zapret2.service  # only if this unit is installed
sudo /usr/local/bin/host-agent --restore /path/to/awg-panel-YYYYMMDD-HHMMSS_NNNNNNNNN-PID.tar.gz.enc
```

After restore, verify file paths, ownership, permissions and the restored
`SOCKET_GROUP` (the restore process rewrites it to the current host's dynamic
`awg-panel` GID). Then start engines first, agent and peer-apply next, panel last,
and backup timer after the panel is healthy:

```sh
sudo systemctl start awg-quick@awg0.service
sudo systemctl start hysteria-server.service telemt.service
sudo systemctl start mtproxyl-zapret2.service  # only if installed
sudo systemctl start awg-panel-agent.service
sudo systemctl start awg-panel-peers.service
sudo systemctl start awg-panel.service
sudo systemctl start awg-panel-backup.timer
```

Keep the encryption key separately: the archive cannot be restored without it.
On a fresh bootstrap the installer creates a new random key. Before restoring an
archive from the previous node, replace `/etc/awg-panel/backup.key` with that
archive's original key (`root:root 0600`); otherwise OpenSSL decryption will
fail. Do not overwrite the old key until its archives are no longer needed.

## Moving a backup to a rebuilt VPS

Before wiping the old VPS, copy both the encrypted archive and the exact key
configured by `BACKUP_KEY_FILE` to storage outside that VPS. With the default
paths, the files are `/var/backups/awg-panel/<archive>.tar.gz.enc` and
`/etc/awg-panel/backup.key`. Losing or regenerating the key makes the archive
unrestorable.

After bootstrapping the new VPS, copy the old key and archive back. Use the
configured paths from the new `/etc/awg-panel/agent.conf` if they differ from
the defaults:

```sh
sudo install -o root -g root -m 0600 ./backup.key /etc/awg-panel/backup.key
sudo install -o root -g root -m 0600 ./<archive>.tar.gz.enc /var/backups/awg-panel/<archive>.tar.gz.enc
```

Read `INTERFACE`, `HYSTERIA_SERVICE`, and `MTPROTO_SERVICE` from
`/etc/awg-panel/agent.conf`; their defaults are `awg0`, `hysteria-server`, and
`telemt`. Stop the backup timer first, then all writers and affected engines:

```sh
sudo systemctl stop awg-panel-backup.timer awg-panel-backup.service
sudo systemctl stop awg-panel.service awg-panel-agent.service awg-panel-peers.service
sudo systemctl stop awg-quick@awg0.service hysteria-server.service telemt.service
sudo systemctl stop mtproxyl-zapret2.service  # only when installed
sudo /usr/local/bin/host-agent --restore /var/backups/awg-panel/<archive>.tar.gz.enc
sudo sysctl --system
```

Replace the example interface and engine unit names with the values from the
new host's agent configuration. Restore itself does not restart or reload any
unit. After checking the restored file ownership, permissions, and
configuration, start services in dependency order:

```sh
sudo systemctl start awg-quick@awg0.service
sudo systemctl start awg-panel-agent.service
sudo systemctl start awg-panel-peers.service
sudo systemctl start awg-panel.service
sudo systemctl start hysteria-server.service telemt.service
sudo systemctl start mtproxyl-zapret2.service  # only when installed
PANEL_PORT=$(sed -n 's/^PANEL_PORT=//p' /etc/awg-panel/panel.env)
curl --fail "http://127.0.0.1:${PANEL_PORT:-5000}/healthz"
sudo systemctl start awg-panel-backup.timer
```

Use the configured interface, engine unit names, and `PANEL_PORT` when they
differ from these defaults. Start the backup timer only after `/healthz` returns
HTTP 200.
