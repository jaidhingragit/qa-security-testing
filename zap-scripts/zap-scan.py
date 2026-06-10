"""
OWASP ZAP automated DAST scan — OWASP Juice Shop
Requires: ZAP running in daemon mode (see README for docker command)
Env vars: ZAP_URL, ZAP_API_KEY, TARGET_URL
"""
import os
import sys
import time

try:
    from zapv2 import ZAPv2
except ImportError:
    sys.exit("Install python-owasp-zap-v2.4: pip install python-owasp-zap-v2.4")

ZAP_URL    = os.getenv("ZAP_URL",    "http://localhost:8080")
ZAP_API_KEY = os.getenv("ZAP_API_KEY", "")
TARGET     = os.getenv("TARGET_URL", "http://localhost:3000")

REPORT_DIR  = os.path.join(os.path.dirname(__file__), "../docs/reports")
REPORT_PATH = os.path.join(REPORT_DIR, "zap-report.html")


def wait_for_scan(status_fn, scan_id, label, interval=3):
    while int(status_fn(scan_id)) < 100:
        progress = status_fn(scan_id)
        print(f"  {label} progress: {progress}%", end="\r", flush=True)
        time.sleep(interval)
    print(f"  {label} progress: 100%  ")


def main():
    print(f"Connecting to ZAP at {ZAP_URL}")
    zap = ZAPv2(apikey=ZAP_API_KEY, proxies={"http": ZAP_URL, "https": ZAP_URL})

    try:
        version = zap.core.version
        print(f"ZAP version: {version}")
    except Exception as exc:
        sys.exit(f"Cannot reach ZAP at {ZAP_URL}: {exc}")

    # --- Spider ---
    print(f"\nStarting spider on {TARGET}")
    spider_id = zap.spider.scan(TARGET, apikey=ZAP_API_KEY)
    wait_for_scan(zap.spider.status, spider_id, "Spider")
    urls_found = len(zap.spider.results(spider_id))
    print(f"Spider complete — {urls_found} URL(s) discovered")

    # --- Active Scan ---
    print(f"\nStarting active scan on {TARGET}")
    ascan_id = zap.ascan.scan(TARGET, apikey=ZAP_API_KEY)
    wait_for_scan(zap.ascan.status, ascan_id, "Active scan", interval=5)
    print("Active scan complete")

    # --- Collect Alerts ---
    alerts = zap.core.alerts(baseurl=TARGET)
    risk_order  = ["High", "Medium", "Low", "Informational"]
    risk_counts = {r: 0 for r in risk_order}
    risk_examples = {}

    for alert in alerts:
        risk = alert.get("risk", "Informational")
        if risk in risk_counts:
            risk_counts[risk] += 1
            if risk not in risk_examples:
                risk_examples[risk] = alert.get("alert", "")

    # --- Print Summary ---
    print("\n" + "=" * 60)
    print("  ZAP Scan Alert Summary")
    print("=" * 60)
    print(f"  {'Risk Level':<18} {'Count':>6}  Example Alert")
    print("  " + "-" * 56)
    for level in risk_order:
        example = risk_examples.get(level, "—")
        print(f"  {level:<18} {risk_counts[level]:>6}  {example}")
    print("  " + "-" * 56)
    print(f"  {'Total':<18} {sum(risk_counts.values()):>6}")
    print("=" * 60)

    # --- Export HTML Report ---
    os.makedirs(REPORT_DIR, exist_ok=True)
    report_html = zap.core.htmlreport(apikey=ZAP_API_KEY)
    with open(REPORT_PATH, "w", encoding="utf-8") as fh:
        fh.write(report_html)
    print(f"\nHTML report saved to: {REPORT_PATH}")


if __name__ == "__main__":
    main()
