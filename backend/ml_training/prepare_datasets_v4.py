"""Prepare expanded v4 message training/validation splits with strict leakage prevention.

Untouched held-out real-world `test.csv` and `eval_transactional_calibration.csv` are never modified
or mixed into training/validation splits.
"""

from __future__ import annotations

import csv
import hashlib
import json
import re
from collections import Counter
from pathlib import Path

from sklearn.model_selection import StratifiedGroupKFold

BACKEND_DIR = Path(__file__).resolve().parent.parent
DATA_DIR = BACKEND_DIR / "data" / "processed" / "messages"
RANDOM_SEED = 42

_URL_RE = re.compile(r"(?:https?://|www\.)[^\s]+", re.IGNORECASE)
_NUM_RE = re.compile(r"\b\d+(?:[.,]\d+)?\b")


def _norm_key(text: str) -> str:
    return " ".join(text.strip().lower().split())


def _template_group(text: str) -> str:
    norm = _URL_RE.sub("__url__", _norm_key(text))
    norm = _NUM_RE.sub("__num__", norm)
    return hashlib.sha1(norm.encode("utf-8")).hexdigest()[:16]


def _build_supplementary_transactional_corpus() -> list[tuple[str, str, str]]:
    """Curated, diverse transactional/promotional/scam messages (separate from eval & test)."""
    rows: list[tuple[str, str, str]] = []

    orders = [
        ("Order #{n} confirmed for {item}. Track status at https://{dom}/orders/{n}", "Legitimate"),
        ("Dear {name}, your {brand} shipment #{n} is out for delivery. View live tracking: https://{dom}/track/{n}", "Legitimate"),
        ("Thanks for shopping with {brand}! Your receipt for order #{n} is at https://{dom}/receipt/{n}", "Legitimate"),
        ("Your {brand} package arrived at your doorstep. Leave delivery feedback: https://{dom}/rate/{n}", "Legitimate"),
        ("Invoice #INV-{n} for Rs. {amt} has been paid. Download PDF copy at https://{dom}/invoices/{n}", "Legitimate"),
        ("Your {brand} subscription renewed for Rs. {amt}. Manage plan settings at https://{dom}/billing", "Legitimate"),
        ("Monthly account statement for {month} is now available. Sign in at https://{dom}/statements", "Legitimate"),
        ("Appointment reminder: {service} on {day} at {time}. Reschedule here: https://{dom}/booking/{n}", "Legitimate"),
        ("Your flight {code} check-in is open. Access boarding pass at https://{dom}/checkin/{n}", "Legitimate"),
        ("Support ticket #{n} received a new reply from {brand} team. Read at https://{dom}/help/{n}", "Legitimate"),
        ("Electricity bill #{n} of Rs. {amt} generated for {month}. View details: https://{dom}/bills/{n}", "Legitimate"),
        ("Hi {name}, shared the {month} project notes and slides at https://{dom}/docs/{n}", "Legitimate"),
        ("Your {brand} warranty registration #{n} is active. View certificate at https://{dom}/warranty", "Legitimate"),
        ("Reminder: {brand} webinar starts in 30 minutes. Join session at https://{dom}/events/{n}", "Legitimate"),
        ("Security notice: A new device signed in to your {brand} workspace. Review activity at https://{dom}/security", "Legitimate"),
        ("Your {brand} newsletter for {month} is live! Read top stories at https://{dom}/blog/{month}", "Legitimate"),
        ("Weekend offer from {brand}: 15% off seasonal essentials. Browse catalog at https://{dom}/catalog", "Legitimate"),
        ("Welcome to {brand}! Complete your profile setup anytime at https://{dom}/profile", "Legitimate"),
    ]

    brands = [
        ("ShopMart", "shopmart.example"),
        ("QuickShip", "quickship.example"),
        ("CloudDocs", "clouddocs.example"),
        ("CityBank", "citybank.example"),
        ("MetroCare", "metrocare.example"),
        ("AirWing", "airwing.example"),
        ("PowerGrid", "powergrid.example"),
        ("WorkHub", "workhub.example"),
    ]
    items = ["wireless mouse", "running shoes", "desk lamp", "coffee beans", "notebook set", "backpack"]
    names = ["Aarav", "Priya", "Rohan", "Neha", "Alex", "Jordan"]
    months = ["January", "February", "March", "April", "May", "June"]
    days = ["Monday", "Tuesday", "Wednesday", "Thursday"]
    times = ["9:30 AM", "11:00 AM", "2:15 PM", "4:45 PM"]
    services = ["dental checkup", "eye exam", "annual physical", "vehicle service"]

    for i, (tmpl, lbl) in enumerate(orders):
        for j in range(12):
            brand, dom = brands[(i + j) % len(brands)]
            msg = tmpl.format(
                n=1040 + i * 31 + j * 7,
                item=items[(i + j) % len(items)],
                name=names[(i + j) % len(names)],
                brand=brand,
                dom=dom,
                amt=250 + (j + 1) * 175,
                month=months[(i + j) % len(months)].lower(),
                service=services[(i + j) % len(services)],
                day=days[(i + j) % len(days)],
                time=times[(i + j) % len(times)],
                code=f"AW-{200 + i + j}",
            )
            rows.append((msg, lbl, "transactional_benign_v4"))

    # Add diverse phishing & scam messages with and without URLs
    scam_templates = [
        ("URGENT: Your {brand} netbanking is suspended. Complete KYC immediately at http://{phish}/kyc", "Phishing"),
        ("Security alert: Confirm your {brand} password and OTP within 2 hours at http://{phish}/login", "Phishing"),
        ("Your {brand} debit card is blocked. Reactivate with PIN and CVV at http://{phish}/unblock", "Phishing"),
        ("Tax refund of Rs. {amt} pending! Submit bank details at http://{phish}/refund", "Phishing"),
        ("Customs parcel on hold! Pay Rs. {amt} clearance fee now at http://{phish}/pay", "Phishing"),
        ("Final notice: Share your 6-digit UPI PIN immediately or your account will be closed.", "Phishing"),
        ("Congratulations! You won a Rs. {amt} jackpot prize! Send processing fee to claim reward now!", "Phishing"),
        ("FLASH SALE 90% OFF luxury watches today only! Click http://{phish}/deal-now", "Spam"),
        ("Earn Rs. {amt} daily from home! No skills needed! Reply YES or visit http://{phish}/jobs", "Spam"),
    ]
    phish_domains = [
        "secure-kyc-update.xyz",
        "account-verify-portal.top",
        "billing-alert-check.click",
        "192.168.10.45",
        "bit.ly",
    ]
    for i, (tmpl, lbl) in enumerate(scam_templates):
        for j in range(6):
            msg = tmpl.format(
                brand=brands[(i + j) % len(brands)][0],
                phish=phish_domains[(i + j) % len(phish_domains)],
                amt=499 + j * 1500,
            )
            rows.append((msg, lbl, "scam_phishing_v4"))

    return rows


def main() -> None:
    def _load(name: str) -> list[tuple[str, str, str]]:
        with (DATA_DIR / name).open("r", encoding="utf-8") as f:
            return [(r["text"], r["label"], r.get("source", "real")) for r in csv.DictReader(f)]

    real_train = _load("train.csv")
    real_val = _load("val.csv")
    real_test = _load("test.csv")
    eval_rows = _load("eval_transactional_calibration.csv")

    forbidden_test_eval_keys = {_norm_key(t) for t, _, _ in real_test + eval_rows}
    forbidden_test_eval_groups = {_template_group(t) for t, _, _ in real_test + eval_rows}
    existing_train_val_keys = {_norm_key(t) for t, _, _ in real_train + real_val}
    existing_train_val_groups = {_template_group(t) for t, _, _ in real_train + real_val}

    supp = _build_supplementary_transactional_corpus()
    filtered_supp: list[tuple[str, str, str]] = []
    seen_supp: set[str] = set()
    excluded_vs_test_eval = 0
    excluded_vs_train_val = 0
    excluded_internal_dup = 0

    for text, label, source in supp:
        nk = _norm_key(text)
        tg = _template_group(text)
        if nk in forbidden_test_eval_keys or tg in forbidden_test_eval_groups:
            excluded_vs_test_eval += 1
            continue
        if nk in existing_train_val_keys or tg in existing_train_val_groups:
            excluded_vs_train_val += 1
            continue
        if nk in seen_supp:
            excluded_internal_dup += 1
            continue
        seen_supp.add(nk)
        filtered_supp.append((text, label, source))

    excluded_leakage = excluded_vs_test_eval + excluded_vs_train_val + excluded_internal_dup

    # Group-aware split of supplementary rows (85% train_v4, 15% val_v4) so no template crosses splits
    groups = [_template_group(t) for t, _, _ in filtered_supp]
    labels = [l for _, l, _ in filtered_supp]
    sgkf = StratifiedGroupKFold(n_splits=6, shuffle=True, random_state=RANDOM_SEED)
    train_idx, val_idx = next(sgkf.split(filtered_supp, labels, groups))

    train_v4 = real_train + [filtered_supp[i] for i in train_idx]
    val_v4 = real_val + [filtered_supp[i] for i in val_idx]

    for fname, data in (("train_v4.csv", train_v4), ("val_v4.csv", val_v4)):
        with (DATA_DIR / fname).open("w", encoding="utf-8", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["text", "label", "source"])
            writer.writerows(data)

    stats = {
        "real_train_rows": len(real_train),
        "real_val_rows": len(real_val),
        "real_test_untouched_rows": len(real_test),
        "eval_transactional_untouched_rows": len(eval_rows),
        "supplementary_added_total": len(filtered_supp),
        "supplementary_excluded_leakage_or_dup": excluded_leakage,
        "supplementary_excluded_breakdown": {
            "vs_test_or_eval": excluded_vs_test_eval,
            "vs_real_train_or_val": excluded_vs_train_val,
            "internal_duplicates": excluded_internal_dup,
        },
        "train_v4_rows": len(train_v4),
        "val_v4_rows": len(val_v4),
        "train_v4_class_dist": dict(Counter(l for _, l, _ in train_v4)),
        "val_v4_class_dist": dict(Counter(l for _, l, _ in val_v4)),
        "train_v4_legit_with_url": sum(
            1 for t, l, _ in train_v4 if l == "Legitimate" and _URL_RE.search(t)
        ),
    }
    (DATA_DIR / "v4_dataset_stats.json").write_text(json.dumps(stats, indent=2), encoding="utf-8")
    print(json.dumps(stats, indent=2))


if __name__ == "__main__":
    main()
