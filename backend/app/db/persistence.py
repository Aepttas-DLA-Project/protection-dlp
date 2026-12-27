from datetime import datetime, timezone
import logging
from typing import Any

from app.db.pool import db_enabled, get_conn, to_json
from app.models.event import EndpointEvent

logger = logging.getLogger("neon_persistence")


def _parse_ts(raw: str | None) -> datetime:
    if raw:
        try:
            dt = datetime.fromisoformat(raw.replace("Z", "+00:00"))
            return dt if dt.tzinfo is not None else dt.replace(tzinfo=timezone.utc)
        except ValueError:
            pass
    return datetime.now(timezone.utc)


def safe_log_audit(
    actor: str,
    action: str,
    resource_type: str,
    resource_id: str | None = None,
    details: dict[str, Any] | None = None,
    ip_address: str | None = None,
) -> None:
    if not db_enabled():
        return
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.audit_logs
                        (actor, action, resource_type, resource_id, details, ip_address)
                    VALUES (%s, %s, %s, %s, %s, %s)
                    """,
                    (
                        actor,
                        action,
                        resource_type,
                        str(resource_id) if resource_id is not None else None,
                        to_json(details or {}),
                        ip_address,
                    ),
                )
    except Exception as exc:
        logger.warning("Failed to write audit log: %s", exc)


def safe_save_endpoint_event(event: EndpointEvent) -> int | None:
    """Persist an EndpointEvent into endpoint_events (plus USB/lineage tables)."""
    if not db_enabled():
        return None
    try:
        meta = event.metadata or {}
        ts = _parse_ts(event.timestamp)
        agent_id = meta.get("agent_id") or event.hostname
        file_size = meta.get("file_size") or meta.get("file_size_bytes") or meta.get("size_bytes")
        process_id = meta.get("process_id")

        with get_conn() as conn:
            with conn.cursor() as cur:
                # Upsert Rust endpoint agent heartbeat automatically
                cur.execute(
                    """
                    INSERT INTO public.endpoint_agents (agent_id, hostname, status, last_heartbeat_at)
                    VALUES (%s, %s, 'ONLINE', %s)
                    ON CONFLICT (agent_id) DO UPDATE SET
                        hostname = EXCLUDED.hostname,
                        status = 'ONLINE',
                        last_heartbeat_at = EXCLUDED.last_heartbeat_at
                    """,
                    (agent_id, event.hostname, ts),
                )

                # Upsert endpoint event
                cur.execute(
                    """
                    INSERT INTO public.endpoint_events (
                        event_id, agent_id, hostname, timestamp, event_type, severity,
                        rule_id, channel, data_class, detector, destination, action,
                        risk_score_impact, correlation_id, user_message, soc_evidence,
                        source_path, destination_path, file_path, file_name, file_size,
                        drive_letter, process_name, process_id, metadata
                    ) VALUES (
                        %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s, %s, %s,
                        %s, %s, %s, %s,
                        %s, %s, %s, %s, %s,
                        %s, %s, %s, %s
                    )
                    ON CONFLICT (event_id) DO UPDATE SET
                        severity = EXCLUDED.severity
                    RETURNING id
                    """,
                    (
                        event.event_id,
                        agent_id,
                        event.hostname,
                        ts,
                        event.event_type.value,
                        event.severity.value,
                        event.rule_id,
                        event.channel,
                        event.data_class.value if event.data_class else None,
                        event.detector,
                        event.destination,
                        event.action.value if event.action else "ALERT",
                        event.risk_score_impact or 0,
                        event.correlation_id,
                        event.user_message,
                        to_json(event.soc_evidence) if event.soc_evidence is not None else None,
                        event.source_path,
                        event.dest_path,
                        event.file_path,
                        event.file_name,
                        int(file_size) if isinstance(file_size, (int, float)) else None,
                        event.drive_letter,
                        event.process_name,
                        int(process_id) if isinstance(process_id, int) else None,
                        to_json(meta),
                    ),
                )
                row = cur.fetchone()
                ep_id = row[0] if row else None

                # Mirror USB events into usb_device_events
                if ep_id and ("USB" in event.event_type.value or event.drive_letter):
                    cur.execute(
                        """
                        INSERT INTO public.usb_device_events (
                            endpoint_event_id, agent_id, hostname, event_type,
                            drive_letter, file_name, file_size, source_path,
                            destination_path, action, severity, data_class,
                            rule_id, metadata, occurred_at
                        ) VALUES (
                            %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s
                        )
                        """,
                        (
                            ep_id,
                            agent_id,
                            event.hostname,
                            event.event_type.value,
                            event.drive_letter,
                            event.file_name,
                            int(file_size) if isinstance(file_size, (int, float)) else None,
                            event.source_path,
                            event.dest_path,
                            event.action.value if event.action else "ALERT",
                            event.severity.value,
                            event.data_class.value if event.data_class else None,
                            event.rule_id,
                            to_json(meta),
                            ts,
                        ),
                    )

                # Mirror event into data_lineage_events
                if ep_id:
                    cur.execute(
                        """
                        INSERT INTO public.data_lineage_events (
                            correlation_id, endpoint_event_id, asset_name,
                            source_location, destination_location, channel,
                            operation, actor, hostname, data_class,
                            action_taken, metadata, occurred_at
                        ) VALUES (
                            %s, %s, %s,
                            %s, %s, %s,
                            %s, %s, %s, %s,
                            %s, %s, %s
                        )
                        """,
                        (
                            event.correlation_id,
                            ep_id,
                            event.file_name or event.file_path,
                            event.source_path or event.file_path,
                            event.destination or event.dest_path or event.drive_letter,
                            event.channel or "Endpoint",
                            event.event_type.value,
                            meta.get("username") or event.hostname,
                            event.hostname,
                            event.data_class.value if event.data_class else None,
                            event.action.value if event.action else "ALERT",
                            to_json(meta),
                            ts,
                        ),
                    )
                return ep_id
    except Exception as exc:
        logger.warning("Failed to persist endpoint event %s: %s", event.event_id, exc)
        return None


def safe_save_genai_eval(
    *,
    user_identifier: str,
    application: str | None,
    destination_ai: str,
    action: str,
    reason: str | None,
    rule_id: str | None,
    data_class: str | None,
    prompt_length: int,
    prompt_preview: str | None,
    scrubbed_preview: str | None,
    findings: list[dict] | None,
    endpoint_event_id: int | None = None,
) -> int | None:
    if not db_enabled():
        return None
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.genai_evaluations (
                        endpoint_event_id, user_identifier, application, destination_ai,
                        action, reason, rule_id, data_class, prompt_length,
                        prompt_preview, scrubbed_preview, findings
                    ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    RETURNING id
                    """,
                    (
                        endpoint_event_id,
                        user_identifier,
                        application,
                        destination_ai,
                        action,
                        reason,
                        rule_id,
                        data_class,
                        prompt_length,
                        prompt_preview,
                        scrubbed_preview,
                        to_json(findings or []),
                    ),
                )
                return cur.fetchone()[0]
    except Exception as exc:
        logger.warning("Failed to persist genai_evaluations row: %s", exc)
        return None


def safe_save_email_eval(
    *,
    sender: str,
    recipients: list[str],
    external_recipients: list[str],
    subject: str | None,
    action: str,
    reason: str | None,
    rule_id: str | None,
    data_class: str | None,
    stripped_attachments: list[int] | None,
    findings: list[dict] | None,
    endpoint_event_id: int | None = None,
) -> int | None:
    if not db_enabled():
        return None
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.email_evaluations (
                        endpoint_event_id, sender, recipients, external_recipients,
                        subject, action, reason, rule_id, data_class,
                        stripped_attachments, findings
                    ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    RETURNING id
                    """,
                    (
                        endpoint_event_id,
                        sender,
                        to_json(recipients),
                        to_json(external_recipients),
                        subject,
                        action,
                        reason,
                        rule_id,
                        data_class,
                        to_json(stripped_attachments or []),
                        to_json(findings or []),
                    ),
                )
                return cur.fetchone()[0]
    except Exception as exc:
        logger.warning("Failed to persist email_evaluations row: %s", exc)
        return None


def safe_save_cloud_eval(
    *,
    source_type: str,
    user_identifier: str,
    provider: str | None,
    destination_url: str | None,
    file_id: str | None,
    file_name: str | None,
    visibility: str | None,
    action: str,
    reason: str | None,
    rule_id: str | None,
    data_class: str | None,
    findings: list[dict] | None,
    endpoint_event_id: int | None = None,
) -> int | None:
    if not db_enabled():
        return None
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.cloud_evaluations (
                        endpoint_event_id, source_type, user_identifier, provider,
                        destination_url, file_id, file_name, visibility,
                        action, reason, rule_id, data_class, findings
                    ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    RETURNING id
                    """,
                    (
                        endpoint_event_id,
                        source_type,
                        user_identifier,
                        provider,
                        destination_url,
                        file_id,
                        file_name,
                        visibility,
                        action,
                        reason,
                        rule_id,
                        data_class,
                        to_json(findings or []),
                    ),
                )
                return cur.fetchone()[0]
    except Exception as exc:
        logger.warning("Failed to persist cloud_evaluations row: %s", exc)
        return None


def safe_save_mobile_eval(
    *,
    device_id: str,
    event_category: str,
    app_source: str,
    app_destination: str | None,
    action: str,
    reason: str | None,
    severity: str,
    findings: list[dict] | None,
    endpoint_event_id: int | None = None,
) -> int | None:
    if not db_enabled():
        return None
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.mobile_events (
                        endpoint_event_id, device_id, event_category,
                        app_source, app_destination, action, reason,
                        severity, findings
                    ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s,%s)
                    RETURNING id
                    """,
                    (
                        endpoint_event_id,
                        device_id,
                        event_category,
                        app_source,
                        app_destination,
                        action,
                        reason,
                        severity,
                        to_json(findings or []),
                    ),
                )
                return cur.fetchone()[0]
    except Exception as exc:
        logger.warning("Failed to persist mobile_events row: %s", exc)
        return None


def safe_save_discovery_scan(
    *,
    host_id: str,
    scan_target: str | None,
    file_path: str,
    is_sensitive: bool,
    classification_tags: list[str],
    findings: list[dict] | None,
    endpoint_event_id: int | None = None,
) -> int | None:
    if not db_enabled():
        return None
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.discovery_scans (
                        endpoint_event_id, host_id, scan_target, file_path,
                        is_sensitive, classification_tags, findings
                    ) VALUES (%s,%s,%s,%s,%s,%s,%s)
                    RETURNING id
                    """,
                    (
                        endpoint_event_id,
                        host_id,
                        scan_target,
                        file_path,
                        is_sensitive,
                        to_json(classification_tags),
                        to_json(findings or []),
                    ),
                )
                scan_id = cur.fetchone()[0]

                # Mirror classification into data_classifications
                top_class = "PUBLIC"
                frameworks: list[str] = []
                if findings:
                    top_class = str(findings[0].get("data_class") or "CONFIDENTIAL")
                    fw_set = set()
                    for f in findings:
                        for fw in f.get("frameworks_violated", []):
                            fw_set.add(fw)
                    frameworks = sorted(fw_set)
                cur.execute(
                    """
                    INSERT INTO public.data_classifications (
                        asset_identifier, asset_type, hostname, data_class,
                        tags, frameworks, classified_by
                    ) VALUES (%s, 'FILE', %s, %s, %s, %s, 'DISCOVERY_SCANNER')
                    """,
                    (
                        file_path,
                        host_id,
                        top_class,
                        to_json(classification_tags),
                        to_json(frameworks),
                    ),
                )
                return scan_id
    except Exception as exc:
        logger.warning("Failed to persist discovery_scans row: %s", exc)
        return None


def safe_save_ocr_scan(
    *,
    user_identifier: str,
    image_name: str,
    action: str,
    reason: str | None,
    detector: str,
    extracted_preview: str | None,
    findings: list[dict] | None,
    endpoint_event_id: int | None = None,
) -> int | None:
    if not db_enabled():
        return None
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.ocr_scans (
                        endpoint_event_id, user_identifier, image_name,
                        action, reason, detector, extracted_preview, findings
                    ) VALUES (%s,%s,%s,%s,%s,%s,%s,%s)
                    RETURNING id
                    """,
                    (
                        endpoint_event_id,
                        user_identifier,
                        image_name,
                        action,
                        reason,
                        detector,
                        extracted_preview,
                        to_json(findings or []),
                    ),
                )
                return cur.fetchone()[0]
    except Exception as exc:
        logger.warning("Failed to persist ocr_scans row: %s", exc)
        return None


def safe_save_edm_dataset(
    *,
    dataset_name: str,
    file_name: str,
    indexed_columns: list[str],
    row_count: int,
    hashes: list[tuple[str, str | None]],
    uploaded_by: str | None = None,
) -> int | None:
    if not db_enabled():
        return None
    try:
        with get_conn() as conn:
            with conn.cursor() as cur:
                cur.execute(
                    """
                    INSERT INTO public.edm_datasets (
                        dataset_name, file_name, indexed_columns,
                        row_count, hash_count, uploaded_by
                    ) VALUES (%s,%s,%s,%s,%s,%s)
                    RETURNING id
                    """,
                    (
                        dataset_name,
                        file_name,
                        to_json(indexed_columns),
                        row_count,
                        len(hashes),
                        uploaded_by,
                    ),
                )
                dataset_id = cur.fetchone()[0]
                for token_hash, col_name in hashes:
                    cur.execute(
                        """
                        INSERT INTO public.edm_hashes (dataset_id, token_hash, column_name)
                        VALUES (%s, %s, %s)
                        ON CONFLICT (dataset_id, token_hash) DO NOTHING
                        """,
                        (dataset_id, token_hash, col_name),
                    )
                return dataset_id
    except Exception as exc:
        logger.warning("Failed to persist edm_datasets row: %s", exc)
        return None
