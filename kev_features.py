"""Read-only comparisons of preserved CISA KEV catalog snapshots.

This module never fetches, updates a snapshot, or infers whether a local system
is vulnerable. A removed item means absent from the later catalog, not fixed.
"""
from __future__ import annotations

from copy import deepcopy
import hashlib
import re

from kev_core import ValidationError, normalize_catalog, parse_time


CHANGE_FIELDS = (
    "vendorProject", "product", "vulnerabilityName", "dateAdded",
    "shortDescription", "requiredAction", "dueDate",
    "knownRansomwareCampaignUse", "notes", "cwes", "forensicTriage",
)
KINDS = {"all", "added", "modified", "removed"}


class SnapshotMismatchError(ValidationError):
    """Stored data cannot be safely interpreted as a matching CISA snapshot."""


def parse_changes_query(query: dict[str, list[str]]) -> dict:
    """Validate HTTP query values before reading either stored catalog."""
    if set(query) - {"before", "after", "kind", "q", "page", "limit"}:
        raise ValidationError("지원하지 않는 변경 비교 조건입니다.")

    def one(key, default=None):
        values = query.get(key, [default])
        if len(values) != 1:
            raise ValidationError("변경 비교 조건이 중복됐습니다.")
        return values[0]

    def integer(key, default=None, maximum=9999999999999999):
        value = one(key, default)
        if not isinstance(value, str) or not re.fullmatch(r"[1-9][0-9]{0,15}", value):
            raise ValidationError("스냅샷 번호와 페이지는 양의 정수여야 합니다.")
        parsed = int(value)
        if parsed > maximum:
            raise ValidationError("페이지 또는 표시 개수가 허용 범위를 넘었습니다.")
        return parsed

    kind, search = one("kind", "all"), one("q", "")
    if kind not in KINDS:
        raise ValidationError("변경 분류가 올바르지 않습니다.")
    if not isinstance(search, str) or len(search) > 200:
        raise ValidationError("검색어는200자 이하여야 합니다.")
    options = {
        "before": integer("before"), "after": integer("after"),
        "kind": kind, "q": search,
        "page": integer("page", "1", 100000), "limit": integer("limit", "20", 100),
    }
    if options["before"] == options["after"]:
        raise ValidationError("서로 다른 실제 수집 버전 두 개를 선택해 주세요.")
    return options


def _catalog(snapshot: dict) -> dict:
    try:
        reading = snapshot["reading"]
        normalized, catalog = normalize_catalog(snapshot["raw"], reading["fetched_at"])
        if normalized != reading:
            raise ValueError
        if snapshot.get("raw_sha256") != hashlib.sha256(snapshot["raw"]).hexdigest():
            raise ValueError
        if snapshot.get("raw_count") not in (None, catalog["count"]):
            raise ValueError
        if snapshot.get("catalog_version") not in (None, catalog["catalogVersion"]):
            raise ValueError
        for item in catalog["vulnerabilities"]:
            for field in CHANGE_FIELDS:
                if field not in item:
                    continue
                if field == "cwes":
                    if not isinstance(item[field], list) or not all(isinstance(value, str) for value in item[field]):
                        raise ValueError
                elif not isinstance(item[field], str):
                    raise ValueError
        return catalog
    except (ValidationError, KeyError, TypeError, ValueError, OverflowError) as exc:
        raise SnapshotMismatchError("저장 원문과 당시 정규화값의 일치를 확인하지 못했습니다. 원본 기록은 유지합니다.") from exc


def _facts(item: dict | None) -> dict | None:
    if item is None:
        return None
    return deepcopy({"cveID": item["cveID"], **{field: item[field] for field in CHANGE_FIELDS if field in item}})


def _same_field(old: dict, new: dict, field: str) -> bool:
    if (field in old) != (field in new):
        return False
    if field == "cwes" and field in old:
        # CWE membership is meaningful; array ordering and duplicates are not.
        return set(old[field]) == set(new[field])
    return old.get(field) == new.get(field)


def _metadata(snapshot: dict) -> dict:
    return deepcopy({key: snapshot[key] for key in (
        "id", "reading", "catalog_version", "raw_sha256",
    )})


def compare_snapshots(before: dict, after: dict, *, kind="all", q="", page=1, limit=20) -> dict:
    """Compare validated immutable snapshots, ordered by actual fetched time/id.

    Summary describes the full pair, while total/pages describe the filtered
    changed-item list. Unknown catalog fields and catalog metadata are ignored.
    """
    options = parse_changes_query({
        "before": [str(before["id"])], "after": [str(after["id"])], "kind": [kind],
        "q": [q], "page": [str(page)], "limit": [str(limit)],
    })
    catalogs = [(snapshot, _catalog(snapshot)) for snapshot in (before, after)]
    catalogs.sort(key=lambda pair: (parse_time(pair[0]["reading"]["fetched_at"]), pair[0]["id"]))
    order_swapped = catalogs[0][0]["id"] != before["id"]
    (before, old_catalog), (after, new_catalog) = catalogs
    old_items = {item["cveID"]: item for item in old_catalog["vulnerabilities"]}
    new_items = {item["cveID"]: item for item in new_catalog["vulnerabilities"]}
    counts = {"added": 0, "modified": 0, "removed": 0, "unchanged": 0}
    changes = []
    search = options["q"].casefold()
    for cve in sorted(old_items.keys() | new_items.keys()):
        old, new = old_items.get(cve), new_items.get(cve)
        fields = [field for field in CHANGE_FIELDS if old is not None and new is not None and not _same_field(old, new, field)]
        change_kind = "added" if old is None else "removed" if new is None else "modified" if fields else "unchanged"
        counts[change_kind] += 1
        if change_kind == "unchanged" or options["kind"] not in ("all", change_kind):
            continue
        if search and not any(search in " ".join(str(item.get(field, "")) for field in ("cveID", "vendorProject", "product", "vulnerabilityName")).casefold() for item in (old, new) if item is not None):
            continue
        changes.append({"cveID": cve, "kind": change_kind, "changed_fields": fields, "before": _facts(old), "after": _facts(new)})
    total = len(changes)
    return {
        "before": _metadata(before), "after": _metadata(after), "order_swapped": order_swapped,
        "summary": {**counts, "total_before": len(old_items), "total_after": len(new_items),
                    "net_change": len(new_items) - len(old_items)},
        "items": changes[(options["page"] - 1) * options["limit"]:options["page"] * options["limit"]],
        "total": total, "page": options["page"], "pages": (total + options["limit"] - 1) // options["limit"],
        "limit": options["limit"], "compared_fields": list(CHANGE_FIELDS),
    }
