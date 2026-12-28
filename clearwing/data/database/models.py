import sqlite3
from datetime import datetime
from pathlib import Path
from typing import Any


class Database:
    """SQLite database for storing scan results and configurations."""

    def __init__(self, db_path: str = "clearwing.db"):
        self.db_path = db_path
        self._init_db()

    def _init_db(self) -> None:
        """Initialize database schema."""
        path = Path(self.db_path)
        path.parent.mkdir(parents=True, exist_ok=True)

        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()

            # Targets table
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS targets (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    ip_address TEXT UNIQUE NOT NULL,
                    hostname TEXT,
                    os TEXT,
                    last_scan TIMESTAMP,
                    scan_state TEXT
                )
            """
            )
            self._add_scan_state_column(cursor)

            # Ports table
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS ports (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_id INTEGER NOT NULL,
                    port INTEGER NOT NULL,
                    protocol TEXT,
                    state TEXT,
                    service TEXT,
                    version TEXT,
                    FOREIGN KEY (target_id) REFERENCES targets(id)
                )
            """
            )

            # Services table
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS services (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    target_id INTEGER NOT NULL,
                    port INTEGER NOT NULL,
                    protocol TEXT,
                    service TEXT,
                    version TEXT,
                    banner TEXT,
                    FOREIGN KEY (target_id) REFERENCES targets(id)
                )
            """
            )

            # Vulnerabilities table
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS vulnerabilities (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    port_id INTEGER NOT NULL,
                    cve_id TEXT,
                    cvss_score REAL,
                    description TEXT,
                    exploit_available BOOLEAN,
                    FOREIGN KEY (port_id) REFERENCES ports(id)
                )
            """
            )

            # Only keep outcomes. Request data and failure details may contain credentials.
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS finding_evidence (
                    vuln_id INTEGER PRIMARY KEY REFERENCES vulnerabilities(id) ON DELETE CASCADE,
                    evidence_level TEXT,
                    confidence TEXT,
                    version_matched BOOLEAN,
                    last_passed BOOLEAN
                )
            """)

            # Exploits table
            cursor.execute(
                """
                CREATE TABLE IF NOT EXISTS exploits (
                    id INTEGER PRIMARY KEY AUTOINCREMENT,
                    vuln_id INTEGER NOT NULL,
                    name TEXT,
                    success BOOLEAN,
                    output TEXT,
                    timestamp TIMESTAMP,
                    FOREIGN KEY (vuln_id) REFERENCES vulnerabilities(id)
                )
            """
            )

            conn.commit()

    @staticmethod
    def _add_scan_state_column(cursor: sqlite3.Cursor) -> None:
        """Add targets.scan_state to a database file created before it existed.

        Rows already in the file keep NULL there: their state was never stored.
        """

        def column_is_missing() -> bool:
            columns = cursor.execute("PRAGMA table_info(targets)").fetchall()
            return "scan_state" not in [name for _, name, *_ in columns]

        if column_is_missing():
            # Take the write lock and look again, in case another process that
            # opened the same file has just added the column.
            cursor.execute("BEGIN IMMEDIATE")
            if column_is_missing():
                cursor.execute("ALTER TABLE targets ADD COLUMN scan_state TEXT")

    def save_scan_result(self, scan_result: Any) -> int:
        """
        Save scan results to database.

        Args:
            scan_result: ScanResult object from CoreEngine

        Returns:
            Target ID in database
        """
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()

            # Insert or update target
            cursor.execute(
                """
                INSERT OR REPLACE INTO targets (ip_address, os, last_scan, scan_state)
                VALUES (?, ?, ?, ?)
            """,
                (
                    scan_result.target,
                    scan_result.os_info,
                    datetime.now(),
                    scan_result.state.value,
                ),
            )

            target_id = cursor.lastrowid

            # Insert services
            for service in scan_result.services:
                cursor.execute(
                    """
                    INSERT INTO services (target_id, port, protocol, service, version, banner)
                    VALUES (?, ?, ?, ?, ?, ?)
                """,
                    (
                        target_id,
                        service["port"],
                        service.get("protocol"),
                        service["service"],
                        service.get("version"),
                        service.get("banner"),
                    ),
                )

            # Insert ports
            for port in scan_result.open_ports:
                cursor.execute(
                    """
                    INSERT INTO ports (target_id, port, protocol, state, service)
                    VALUES (?, ?, ?, ?, ?)
                """,
                    (target_id, port["port"], port["protocol"], port["state"], port["service"]),
                )

                port_id = cursor.lastrowid

                # Insert vulnerabilities for this port
                port_vulns = [
                    v for v in scan_result.vulnerabilities if v.get("port") == port["port"]
                ]
                for vuln in port_vulns:
                    cursor.execute(
                        """
                        INSERT INTO vulnerabilities (port_id, cve_id, cvss_score, description)
                        VALUES (?, ?, ?, ?)
                    """,
                        (port_id, vuln.get("cve"), vuln.get("cvss"), vuln.get("description")),
                    )

                    vuln_id = cursor.lastrowid

                    last = vuln.get("last_check")
                    passed = last.get("passed") if isinstance(last, dict) else None
                    matched = vuln.get("version_matched")
                    cursor.execute(
                        """INSERT INTO finding_evidence
                           (vuln_id, evidence_level, confidence, version_matched, last_passed)
                           VALUES (?, ?, ?, ?, ?)""",
                        (
                            vuln_id,
                            vuln.get("evidence_level"),
                            vuln.get("confidence"),
                            matched if isinstance(matched, bool) else None,
                            passed if isinstance(passed, bool) else None,
                        ),
                    )

                    # Insert exploits for this vulnerability
                    vuln_exploits = [
                        e for e in scan_result.exploits if e.get("cve") == vuln.get("cve")
                    ]
                    for exploit in vuln_exploits:
                        cursor.execute(
                            """
                            INSERT INTO exploits (vuln_id, name, success, output, timestamp)
                            VALUES (?, ?, ?, ?, ?)
                        """,
                            (
                                vuln_id,
                                exploit.get("exploit_name"),
                                exploit.get("success"),
                                exploit.get("message", ""),
                                datetime.now(),
                            ),
                        )

            conn.commit()
            return target_id

    def get_target(self, ip_address: str) -> dict[str, Any] | None:
        """Get target information by IP address."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM targets WHERE ip_address = ?", (ip_address,))
            row = cursor.fetchone()
            return dict(row) if row else None

    def get_target_history(self, ip_address: str) -> list[dict[str, Any]]:
        """Get scan history for a target."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            cursor.execute(
                """
                SELECT t.*, p.port, p.service, p.state, v.cve_id, v.cvss_score, e.name as exploit_name, e.success
                FROM targets t
                LEFT JOIN ports p ON t.id = p.target_id
                LEFT JOIN vulnerabilities v ON p.id = v.port_id
                LEFT JOIN exploits e ON v.id = e.vuln_id
                WHERE t.ip_address = ?
                ORDER BY t.last_scan DESC
            """,
                (ip_address,),
            )

            return [dict(row) for row in cursor.fetchall()]

    def get_target_findings(self, target_id: int) -> dict[str, list[dict[str, Any]]]:
        """Get a target's ports, services, vulnerabilities and exploits, using ScanResult's keys.

        SELECT DISTINCT because save_scan_result matches vulnerabilities to ports by
        number and exploits to vulnerabilities by CVE, so one finding can be stored
        under several parents.
        """
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()

            cursor.execute(
                """
                SELECT DISTINCT port, protocol, state, service
                FROM ports
                WHERE target_id = ?
                ORDER BY port, protocol
            """,
                (target_id,),
            )
            open_ports = [dict(row) for row in cursor.fetchall()]

            cursor.execute(
                """
                SELECT port, service, banner, version, protocol
                FROM services
                WHERE target_id = ?
                ORDER BY port, protocol
            """,
                (target_id,),
            )
            services = [dict(row) for row in cursor.fetchall()]

            cursor.execute(
                """
                SELECT DISTINCT v.cve_id AS cve, v.description, v.cvss_score AS cvss,
                                p.port, p.service, f.evidence_level, f.confidence,
                                f.version_matched, f.last_passed
                FROM vulnerabilities v
                LEFT JOIN finding_evidence f ON f.vuln_id = v.id
                JOIN ports p ON v.port_id = p.id
                WHERE p.target_id = ?
                ORDER BY p.port, v.cve_id
            """,
                (target_id,),
            )
            vulnerabilities = []
            for row in cursor.fetchall():
                finding = dict(row)
                # Preserve the old shape for rows with no recorded evidence.
                for key in ("evidence_level", "confidence"):
                    if finding[key] is None:
                        del finding[key]
                matched = finding.pop("version_matched")
                if matched is not None:
                    finding["version_matched"] = bool(matched)
                passed = finding.pop("last_passed")
                if passed is not None:
                    finding["last_check"] = {"passed": bool(passed)}
                vulnerabilities.append(finding)

            cursor.execute(
                """
                SELECT DISTINCT v.cve_id AS cve, e.name AS exploit_name, e.success,
                                e.output AS message
                FROM exploits e
                JOIN vulnerabilities v ON e.vuln_id = v.id
                JOIN ports p ON v.port_id = p.id
                WHERE p.target_id = ?
                ORDER BY v.cve_id, e.name
            """,
                (target_id,),
            )
            # SQLite has no boolean type: success comes back as 0 or 1.
            exploits = [{**dict(row), "success": bool(row["success"])} for row in cursor.fetchall()]

        return {
            "open_ports": open_ports,
            "services": services,
            "vulnerabilities": vulnerabilities,
            "exploits": exploits,
        }

    def get_all_targets(self) -> list[dict[str, Any]]:
        """Get all targets in database."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM targets ORDER BY last_scan DESC")
            return [dict(row) for row in cursor.fetchall()]

    def delete_target(self, ip_address: str) -> None:
        """Delete a target and all associated data."""
        with sqlite3.connect(self.db_path) as conn:
            cursor = conn.cursor()
            cursor.execute("DELETE FROM targets WHERE ip_address = ?", (ip_address,))
            conn.commit()

    def search_vulnerabilities(self, cve_pattern: str = "%") -> list[dict[str, Any]]:
        """Search vulnerabilities by CVE pattern."""
        with sqlite3.connect(self.db_path) as conn:
            conn.row_factory = sqlite3.Row
            cursor = conn.cursor()
            cursor.execute(
                """
                SELECT v.*, p.port, p.service, t.ip_address
                FROM vulnerabilities v
                JOIN ports p ON v.port_id = p.id
                JOIN targets t ON p.target_id = t.id
                WHERE v.cve_id LIKE ?
            """,
                (cve_pattern,),
            )
            return [dict(row) for row in cursor.fetchall()]
