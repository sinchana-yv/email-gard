from __future__ import annotations

import asyncio
from concurrent.futures import ThreadPoolExecutor
import hashlib
import html as html_lib
import logging
import threading
from datetime import datetime, timezone
from typing import Any

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

from app.config import get_settings, get_supabase_admin
from app.extractors import decode_gmail_raw_b64, extract_email_views
from app.scanner import scanner

logger = logging.getLogger("gmail_guard.poller")

GMAIL_SCOPES = [
    "https://www.googleapis.com/auth/gmail.readonly",
    "https://www.googleapis.com/auth/gmail.modify",
    "https://www.googleapis.com/auth/gmail.send",
]
LABEL_SUSPICIOUS = "AI-Guard/Suspicious"
LABEL_BLOCKED = "AI-Guard/Blocked"
GENESIS_HASH = "0" * 64

_user_sync_locks: dict[str, asyncio.Lock] = {}
_creds_cache_lock = threading.Lock()
_creds_cache: dict[str, Credentials] = {}
_creds_generation: dict[str, int] = {}
_thread_local = threading.local()


def invalidate_gmail_credentials_cache(user_id: str) -> None:
    """Drop cached Google OAuth credentials for a user (e.g., after token reconnect)."""
    with _creds_cache_lock:
        _creds_cache.pop(user_id, None)
        _creds_generation[user_id] = _creds_generation.get(user_id, 0) + 1


def _get_user_lock(user_id: str) -> asyncio.Lock:
    if user_id not in _user_sync_locks:
        _user_sync_locks[user_id] = asyncio.Lock()
    return _user_sync_locks[user_id]


def canonical_ts(dt: datetime | str | None = None) -> str:
    """Return canonical UTC second-precision ISO string ending in Z."""
    if dt is None:
        parsed = datetime.now(timezone.utc)
    elif isinstance(dt, str):
        parsed = datetime.fromisoformat(dt.replace("Z", "+00:00"))
    else:
        parsed = dt
    return parsed.astimezone(timezone.utc).replace(microsecond=0).strftime("%Y-%m-%dT%H:%M:%SZ")


def compute_audit_entry_hash(
    user_id: str,
    gmail_message_id: str,
    event_type: str,
    verdict: str,
    final_score: float,
    content_hash: str,
    prev_hash: str,
    created_at_iso: str,
) -> str:
    """Compute deterministic SHA-256 hash linking an audit entry to prev_hash."""
    payload = "|".join(
        [
            str(user_id),
            str(gmail_message_id),
            str(event_type),
            str(verdict),
            f"{float(final_score):.4f}",
            str(content_hash),
            str(prev_hash),
            canonical_ts(created_at_iso),
        ]
    )
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def append_audit_chain_entry(
    user_id: str,
    scan_id: str | None,
    gmail_message_id: str,
    event_type: str,
    verdict: str,
    final_score: float,
    content_hash: str,
) -> dict[str, Any]:
    """Append a hash-chained audit record for the user."""
    sb = get_supabase_admin()
    latest_res = (
        sb.table("audit_chain")
        .select("entry_hash")
        .eq("user_id", user_id)
        .order("created_at", desc=True)
        .limit(1)
        .execute()
    )
    prev_hash = latest_res.data[0]["entry_hash"] if latest_res.data else GENESIS_HASH
    created_iso = canonical_ts()
    entry_hash = compute_audit_entry_hash(
        user_id=user_id,
        gmail_message_id=gmail_message_id,
        event_type=event_type,
        verdict=verdict,
        final_score=final_score,
        content_hash=content_hash,
        prev_hash=prev_hash,
        created_at_iso=created_iso,
    )
    row = {
        "user_id": user_id,
        "scan_id": scan_id,
        "gmail_message_id": gmail_message_id,
        "event_type": event_type,
        "verdict": verdict,
        "final_score": round(float(final_score), 4),
        "content_hash": content_hash,
        "prev_hash": prev_hash,
        "entry_hash": entry_hash,
        "created_at": created_iso,
    }
    res = sb.table("audit_chain").insert(row).execute()
    return res.data[0] if res.data else row


def build_gmail_service_for_user(user_id: str) -> Any:
    """Return an authorized Gmail service using cached OAuth credentials when valid."""
    settings = get_settings()
    if not settings.google_oauth_configured:
        raise RuntimeError(
            "GOOGLE_CLIENT_ID and GOOGLE_CLIENT_SECRET must be configured in backend/.env."
        )

    with _creds_cache_lock:
        creds = _creds_cache.get(user_id)
        gen = _creds_generation.get(user_id, 0)

    if creds is None:
        sb = get_supabase_admin()
        rpc_res = sb.rpc("get_gmail_refresh_token", {"p_user_id": user_id}).execute()
        refresh_token = rpc_res.data
        if not refresh_token or not isinstance(refresh_token, str):
            raise ValueError("No Gmail refresh token stored for this user.")

        creds = Credentials(
            token=None,
            refresh_token=refresh_token,
            token_uri="https://oauth2.googleapis.com/token",
            client_id=settings.google_client_id,
            client_secret=settings.google_client_secret,
            scopes=GMAIL_SCOPES,
        )
        with _creds_cache_lock:
            _creds_cache[user_id] = creds
            gen = _creds_generation.get(user_id, 0)

    if not creds.valid:
        with _creds_cache_lock:
            if not creds.valid:
                creds.refresh(Request())

    # Reuse per-thread Gmail service to keep HTTP/TLS connections alive
    cache_map: dict[str, tuple[int, str | None, Any]] | None = getattr(
        _thread_local, "gmail_services", None
    )
    if cache_map is None:
        cache_map = {}
        _thread_local.gmail_services = cache_map

    cached = cache_map.get(user_id)
    if cached is not None and cached[0] == gen and cached[1] == creds.token:
        return cached[2]

    service = build("gmail", "v1", credentials=creds, cache_discovery=False)
    cache_map[user_id] = (gen, creds.token, service)
    return service


def ensure_ai_guard_labels(
    service: Any,
    cached_labels: dict[str, str] | None = None,
    force_refresh: bool = False,
) -> dict[str, str]:
    """Ensure AI-Guard/Suspicious and AI-Guard/Blocked labels exist in Gmail."""
    result: dict[str, str] = dict(cached_labels or {})
    if not force_refresh and result.get("suspicious") and result.get("blocked"):
        return result

    resp = service.users().labels().list(userId="me").execute()
    by_name = {lbl["name"]: lbl["id"] for lbl in resp.get("labels", [])}

    label_specs = [
        ("suspicious", LABEL_SUSPICIOUS, {"backgroundColor": "#fce8b2", "textColor": "#7f6000"}),
        ("blocked", LABEL_BLOCKED, {"backgroundColor": "#f4c7c3", "textColor": "#a50e0e"}),
    ]

    for key, name, color in label_specs:
        if name in by_name:
            result[key] = by_name[name]
            continue
        try:
            created = (
                service.users()
                .labels()
                .create(
                    userId="me",
                    body={
                        "name": name,
                        "labelListVisibility": "labelShow",
                        "messageListVisibility": "show",
                        "color": color,
                    },
                )
                .execute()
            )
            result[key] = created["id"]
        except HttpError:
            created = (
                service.users()
                .labels()
                .create(
                    userId="me",
                    body={
                        "name": name,
                        "labelListVisibility": "labelShow",
                        "messageListVisibility": "show",
                    },
                )
                .execute()
            )
            result[key] = created["id"]

    return result


def apply_ai_guard_label(
    service: Any,
    label_ids: dict[str, str],
    gmail_message_id: str,
    verdict: str,
    current_labels: set[str] | None = None,
) -> None:
    """Apply matching AI-Guard label on a Gmail message and remove the conflicting one."""
    sus_id = label_ids.get("suspicious")
    blk_id = label_ids.get("blocked")
    add_labels: list[str] = []
    remove_labels: list[str] = []

    if verdict == "blocked":
        if blk_id and (current_labels is None or blk_id not in current_labels):
            add_labels.append(blk_id)
        if sus_id and (current_labels is None or sus_id in current_labels):
            remove_labels.append(sus_id)
    elif verdict == "suspicious":
        if sus_id and (current_labels is None or sus_id not in current_labels):
            add_labels.append(sus_id)
        if blk_id and (current_labels is None or blk_id in current_labels):
            remove_labels.append(blk_id)
    else:
        if sus_id and (current_labels is None or sus_id in current_labels):
            remove_labels.append(sus_id)
        if blk_id and (current_labels is None or blk_id in current_labels):
            remove_labels.append(blk_id)

    if not add_labels and not remove_labels:
        return

    service.users().messages().modify(
        userId="me",
        id=gmail_message_id,
        body={"addLabelIds": add_labels, "removeLabelIds": remove_labels},
    ).execute()


def _internal_date_to_iso(internal_date_ms: str | int | None) -> str:
    try:
        ms = int(internal_date_ms or 0)
        if ms > 0:
            return datetime.fromtimestamp(ms / 1000.0, tz=timezone.utc).isoformat()
    except (TypeError, ValueError):
        pass
    return datetime.now(timezone.utc).isoformat()


def _determine_folder(gmail_labels: list[str]) -> str:
    if "SENT" in gmail_labels and "INBOX" not in gmail_labels:
        return "SENT"
    if "INBOX" in gmail_labels:
        return "INBOX"
    return "ARCHIVE"


def _build_scan_row_payload(
    user_id: str,
    gmail_message_id: str,
    msg_resp: dict[str, Any],
    extracted: dict[str, Any],
    scan_res: dict[str, Any],
) -> tuple[dict[str, Any], list[str]]:
    """Build scan_results row payload and extract Gmail label IDs."""
    gmail_labels = list(msg_resp.get("labelIds") or [])
    is_unread = "UNREAD" in gmail_labels
    received_at = _internal_date_to_iso(msg_resp.get("internalDate"))
    decoded_snippet = html_lib.unescape(msg_resp.get("snippet") or "")

    row_payload = {
        "user_id": user_id,
        "gmail_message_id": gmail_message_id,
        "thread_id": msg_resp.get("threadId"),
        "sender": extracted["from_header"],
        "sender_domain": extracted["sender_domain"],
        "subject": html_lib.unescape(extracted["subject"])[:500],
        "snippet": decoded_snippet[:300],
        "received_at": received_at,
        "content_hash": extracted["content_hash"],
        "verdict": scan_res["verdict"],
        "final_score": scan_res["final_score"],
        "hidden_ratio": scan_res["hidden_ratio"],
        "sender_trust": scan_res["sender_trust"],
        "techniques_found": scan_res["techniques_found"],
        "signal_breakdown": scan_res["signal_breakdown"],
        "hidden_preview": scan_res["hidden_preview"][:500],
        "has_attachments": len(extracted["attachments"]) > 0,
        "attachment_summary": scan_res["attachment_summary"],
        "is_unread": is_unread,
        "folder": _determine_folder(gmail_labels),
        "updated_at": datetime.now(timezone.utc).isoformat(),
    }
    return row_payload, gmail_labels


def upsert_scanned_message(
    service: Any,
    user_id: str,
    gmail_message_id: str,
    msg_resp: dict[str, Any],
    extracted: dict[str, Any],
    scan_res: dict[str, Any],
    label_ids: dict[str, str],
    apply_label: bool = True,
    event_type: str = "scan",
    record_audit: bool = True,
) -> dict[str, Any]:
    """Label a scanned Gmail message and upsert its metadata into scan_results."""
    row_payload, gmail_labels = _build_scan_row_payload(
        user_id, gmail_message_id, msg_resp, extracted, scan_res
    )
    if apply_label:
        apply_ai_guard_label(
            service,
            label_ids,
            gmail_message_id,
            scan_res["verdict"],
            current_labels=set(gmail_labels),
        )

    sb = get_supabase_admin()
    upsert_res = (
        sb.table("scan_results")
        .upsert(row_payload, on_conflict="user_id,gmail_message_id")
        .execute()
    )
    saved_row = upsert_res.data[0] if upsert_res.data else row_payload

    if record_audit:
        try:
            append_audit_chain_entry(
                user_id=user_id,
                scan_id=saved_row.get("id"),
                gmail_message_id=gmail_message_id,
                event_type=event_type,
                verdict=scan_res["verdict"],
                final_score=scan_res["final_score"],
                content_hash=extracted["content_hash"],
            )
        except Exception as audit_exc:
            logger.warning("Failed to append audit_chain entry: %s", audit_exc)

    return {
        "extracted": extracted,
        "scan": scan_res,
        "row": saved_row,
        "gmail_labels": gmail_labels,
    }


def _fetch_and_extract_message(user_id: str, msg_id: str) -> tuple[str, dict[str, Any], dict[str, Any]]:
    """Fetch raw Gmail message and extract dual-view representation using thread-local service."""
    service = build_gmail_service_for_user(user_id)
    msg_resp = (
        service.users()
        .messages()
        .get(userId="me", id=msg_id, format="raw")
        .execute()
    )
    raw_bytes = decode_gmail_raw_b64(msg_resp["raw"])
    extracted = extract_email_views(raw_bytes)
    return msg_id, msg_resp, extracted


def scan_and_upsert_messages_batch(
    user_id: str,
    msg_ids: list[str],
    label_ids: dict[str, str],
    apply_label: bool = True,
    event_type: str = "scan",
    record_audit: bool = True,
) -> list[dict[str, Any]]:
    """Fetch and extract messages in parallel, score with DeBERTa, label, and batch-upsert."""
    if not msg_ids:
        return []
    if len(msg_ids) == 1:
        service = build_gmail_service_for_user(user_id)
        return [
            scan_and_upsert_message(
                service,
                user_id,
                msg_ids[0],
                label_ids,
                apply_label=apply_label,
                event_type=event_type,
                record_audit=record_audit,
            )
        ]

    fetched: dict[str, tuple[dict[str, Any], dict[str, Any]]] = {}
    workers = min(6, len(msg_ids))
    with ThreadPoolExecutor(max_workers=workers) as pool:
        futures = {pool.submit(_fetch_and_extract_message, user_id, mid): mid for mid in msg_ids}
        for fut, mid in futures.items():
            try:
                _, msg_resp, extracted = fut.result()
                fetched[mid] = (msg_resp, extracted)
            except Exception as exc:
                logger.warning("Failed fetching message %s for user %s: %s", mid, user_id, exc)

    if not fetched:
        return []

    items: list[tuple[str, dict[str, Any], dict[str, Any], dict[str, Any], dict[str, Any], list[str]]] = []
    for mid in msg_ids:
        if mid not in fetched:
            continue
        msg_resp, extracted = fetched[mid]
        try:
            scan_res = scanner.scan_extracted_email(extracted)
            row_payload, gmail_labels = _build_scan_row_payload(
                user_id, mid, msg_resp, extracted, scan_res
            )
            items.append((mid, msg_resp, extracted, scan_res, row_payload, gmail_labels))
        except Exception as exc:
            logger.warning("Failed scanning message %s for user %s: %s", mid, user_id, exc)

    if not items:
        return []

    if apply_label:
        def _label_one(mid: str, verdict: str, cur_labels: list[str]) -> None:
            try:
                svc = build_gmail_service_for_user(user_id)
                apply_ai_guard_label(svc, label_ids, mid, verdict, current_labels=set(cur_labels))
            except Exception as exc:
                logger.warning("Failed labeling message %s for user %s: %s", mid, user_id, exc)

        with ThreadPoolExecutor(max_workers=min(6, len(items))) as pool:
            for mid, _, _, scan_res, _, gmail_labels in items:
                pool.submit(_label_one, mid, scan_res["verdict"], gmail_labels)

    sb = get_supabase_admin()
    payloads = [item[4] for item in items]
    upsert_res = (
        sb.table("scan_results")
        .upsert(payloads, on_conflict="user_id,gmail_message_id")
        .execute()
    )
    saved_by_msg = {
        r["gmail_message_id"]: r for r in (upsert_res.data or []) if r.get("gmail_message_id")
    }

    if record_audit:
        try:
            latest_res = (
                sb.table("audit_chain")
                .select("entry_hash")
                .eq("user_id", user_id)
                .order("created_at", desc=True)
                .limit(1)
                .execute()
            )
            prev_hash = latest_res.data[0]["entry_hash"] if latest_res.data else GENESIS_HASH
            audit_rows: list[dict[str, Any]] = []
            for mid, _, extracted, scan_res, row_payload, _ in items:
                saved_row = saved_by_msg.get(mid, row_payload)
                created_iso = canonical_ts()
                entry_hash = compute_audit_entry_hash(
                    user_id=user_id,
                    gmail_message_id=mid,
                    event_type=event_type,
                    verdict=scan_res["verdict"],
                    final_score=scan_res["final_score"],
                    content_hash=extracted["content_hash"],
                    prev_hash=prev_hash,
                    created_at_iso=created_iso,
                )
                audit_rows.append(
                    {
                        "user_id": user_id,
                        "scan_id": saved_row.get("id"),
                        "gmail_message_id": mid,
                        "event_type": event_type,
                        "verdict": scan_res["verdict"],
                        "final_score": round(float(scan_res["final_score"]), 4),
                        "content_hash": extracted["content_hash"],
                        "prev_hash": prev_hash,
                        "entry_hash": entry_hash,
                        "created_at": created_iso,
                    }
                )
                prev_hash = entry_hash
            if audit_rows:
                sb.table("audit_chain").insert(audit_rows).execute()
        except Exception as audit_exc:
            logger.warning("Failed to append audit_chain batch: %s", audit_exc)

    results: list[dict[str, Any]] = []
    for mid, _, extracted, scan_res, row_payload, gmail_labels in items:
        results.append(
            {
                "extracted": extracted,
                "scan": scan_res,
                "row": saved_by_msg.get(mid, row_payload),
                "gmail_labels": gmail_labels,
            }
        )
    return results


def scan_and_upsert_message(
    service: Any,
    user_id: str,
    gmail_message_id: str,
    label_ids: dict[str, str],
    apply_label: bool = True,
    event_type: str = "scan",
    record_audit: bool = True,
) -> dict[str, Any]:
    """Fetch raw Gmail message, run extractor + scanner, label in Gmail, upsert scan_results."""
    msg_resp = (
        service.users()
        .messages()
        .get(userId="me", id=gmail_message_id, format="raw")
        .execute()
    )
    raw_bytes = decode_gmail_raw_b64(msg_resp["raw"])
    extracted = extract_email_views(raw_bytes)
    scan_res = scanner.scan_extracted_email(extracted)
    return upsert_scanned_message(
        service=service,
        user_id=user_id,
        gmail_message_id=gmail_message_id,
        msg_resp=msg_resp,
        extracted=extracted,
        scan_res=scan_res,
        label_ids=label_ids,
        apply_label=apply_label,
        event_type=event_type,
        record_audit=record_audit,
    )


def _sync_user_mailbox_sync(user_id: str, force_full: bool = False) -> dict[str, Any]:
    """Synchronous Gmail sync implementation (runs inside asyncio.to_thread)."""
    sb = get_supabase_admin()
    conn_res = (
        sb.table("user_connections")
        .select("*")
        .eq("user_id", user_id)
        .limit(1)
        .execute()
    )
    conn = conn_res.data[0] if conn_res.data else {}
    last_history_id = conn.get("last_history_id")
    cached_labels = conn.get("label_ids") or {}

    service = build_gmail_service_for_user(user_id)
    label_ids = ensure_ai_guard_labels(service, cached_labels)

    message_ids: list[str] = []
    new_history_id: str | None = last_history_id

    if last_history_id and not force_full:
        try:
            history_resp = (
                service.users()
                .history()
                .list(
                    userId="me",
                    startHistoryId=last_history_id,
                    historyTypes=["messageAdded"],
                )
                .execute()
            )
            new_history_id = str(history_resp.get("historyId") or last_history_id)
            for h in history_resp.get("history", []):
                for added in h.get("messagesAdded", []):
                    msg = added.get("message", {})
                    if msg.get("id"):
                        message_ids.append(msg["id"])
        except HttpError as exc:
            if exc.resp.status == 404:
                last_history_id = None
            else:
                raise

    if not last_history_id or force_full:
        profile = service.users().getProfile(userId="me").execute()
        new_history_id = str(profile.get("historyId") or new_history_id or "")
        list_resp = (
            service.users()
            .messages()
            .list(userId="me", q="newer_than:2d", maxResults=20)
            .execute()
        )
        message_ids = [m["id"] for m in list_resp.get("messages", []) if m.get("id")]
        if not message_ids:
            fallback_resp = (
                service.users().messages().list(userId="me", maxResults=20).execute()
            )
            message_ids = [
                m["id"] for m in fallback_resp.get("messages", []) if m.get("id")
            ]

    unique_ids = list(dict.fromkeys(message_ids))

    existing_ids: set[str] = set()
    if unique_ids and not force_full:
        existing_res = (
            sb.table("scan_results")
            .select("gmail_message_id")
            .eq("user_id", user_id)
            .in_("gmail_message_id", unique_ids)
            .execute()
        )
        existing_ids = {r["gmail_message_id"] for r in (existing_res.data or [])}

    to_scan = [
        msg_id for msg_id in unique_ids if force_full or msg_id not in existing_ids
    ]
    scanned_results = scan_and_upsert_messages_batch(
        user_id=user_id,
        msg_ids=to_scan,
        label_ids=label_ids,
        apply_label=True,
    )
    scanned_count = len(scanned_results)

    now_iso = datetime.now(timezone.utc).isoformat()
    sb.table("user_connections").upsert(
        {
            "user_id": user_id,
            "label_ids": label_ids,
            "last_history_id": new_history_id,
            "sync_status": "ok",
            "last_synced_at": now_iso,
            "updated_at": now_iso,
        },
        on_conflict="user_id",
    ).execute()

    return {
        "scanned_count": scanned_count,
        "total_checked": len(unique_ids),
        "history_id": new_history_id,
    }


async def sync_user_mailbox(user_id: str, force_full: bool = False) -> dict[str, Any]:
    """Serialize sync per user and execute blocking Gmail + DeBERTa calls in a worker thread."""
    lock = _get_user_lock(user_id)
    async with lock:
        return await asyncio.to_thread(_sync_user_mailbox_sync, user_id, force_full)


async def background_poller_loop(stop_event: asyncio.Event) -> None:
    """Background worker polling connected Gmail accounts every 4 seconds."""
    logger.info("Starting Gmail Guard 4-second background poller.")
    backoff_seconds = 4.0
    while not stop_event.is_set():
        rate_limited = False
        try:
            settings = get_settings()
            if settings.supabase_configured and settings.google_oauth_configured and scanner.is_loaded:
                sb = get_supabase_admin()
                users_res = await asyncio.to_thread(
                    lambda: sb.table("user_connections")
                    .select("user_id")
                    .not_.is_("vault_secret_id", "null")
                    .execute()
                )
                for row in users_res.data or []:
                    uid = row.get("user_id")
                    if not uid:
                        continue
                    try:
                        await sync_user_mailbox(uid, force_full=False)
                    except HttpError as http_exc:
                        if http_exc.resp.status in (403, 429):
                            rate_limited = True
                            logger.warning("Gmail API rate limit for user %s; backing off.", uid)
                        else:
                            logger.warning("Poller Gmail error for user %s: %s", uid, http_exc)
                    except Exception as user_exc:
                        logger.warning("Poller sync failed for user %s: %s", uid, user_exc)
        except Exception as loop_exc:
            logger.warning("Poller loop iteration error: %s", loop_exc)

        backoff_seconds = min(30.0, backoff_seconds * 2) if rate_limited else 4.0
        try:
            await asyncio.wait_for(stop_event.wait(), timeout=backoff_seconds)
        except asyncio.TimeoutError:
            pass
