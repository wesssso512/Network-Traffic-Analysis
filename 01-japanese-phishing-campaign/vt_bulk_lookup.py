"""
VirusTotal Bulk Lookup Script
==============================

Usage:

Requirements:
    pip install requests pandas openpyxl
"""

import requests
import pandas as pd
import time
import json
from datetime import datetime
from pathlib import Path

# ============================================================
# CONFIGURATION
# ============================================================
API_KEY = "ُEnter Your API_Key" 

# Input files 
IPS_INPUT_FILE = "ips_to_check.csv"         
DOMAINS_INPUT_FILE = "domains_to_check.csv"  

# Output files
IPS_OUTPUT_FILE = "vt_results_ips.csv"
DOMAINS_OUTPUT_FILE = "vt_results_domains.csv"

# Rate limiting 
DELAY_SECONDS = 16  

# ============================================================
# VT API FUNCTIONS
# ============================================================

def check_ip(ip):
    """Lookup an IP address on VirusTotal"""
    url = f"https://www.virustotal.com/api/v3/ip_addresses/{ip}"
    headers = {"x-apikey": API_KEY}
    
    try:
        response = requests.get(url, headers=headers, timeout=30)
        if response.status_code == 200:
            data = response.json()
            attrs = data.get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            
            return {
                "ip": ip,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "country": attrs.get("country", "N/A"),
                "asn": attrs.get("asn", "N/A"),
                "as_owner": attrs.get("as_owner", "N/A"),
                "network": attrs.get("network", "N/A"),
                "last_analysis_date": datetime.fromtimestamp(
                    attrs.get("last_analysis_date", 0)
                ).strftime("%Y-%m-%d") if attrs.get("last_analysis_date") else "N/A",
                "reputation": attrs.get("reputation", 0),
                "status": "OK"
            }
        elif response.status_code == 404:
            return {"ip": ip, "status": "NOT_FOUND_IN_VT"}
        elif response.status_code == 429:
            return {"ip": ip, "status": "RATE_LIMITED"}
        else:
            return {"ip": ip, "status": f"ERROR_{response.status_code}"}
    except Exception as e:
        return {"ip": ip, "status": f"EXCEPTION: {str(e)}"}


def check_domain(domain):
    """Lookup a domain on VirusTotal"""
    url = f"https://www.virustotal.com/api/v3/domains/{domain}"
    headers = {"x-apikey": API_KEY}
    
    try:
        response = requests.get(url, headers=headers, timeout=30)
        if response.status_code == 200:
            data = response.json()
            attrs = data.get("data", {}).get("attributes", {})
            stats = attrs.get("last_analysis_stats", {})
            
            # Categories
            categories = attrs.get("categories", {})
            cat_summary = ", ".join(set(categories.values())) if categories else "N/A"
            
            return {
                "domain": domain,
                "malicious": stats.get("malicious", 0),
                "suspicious": stats.get("suspicious", 0),
                "harmless": stats.get("harmless", 0),
                "undetected": stats.get("undetected", 0),
                "categories": cat_summary,
                "registrar": attrs.get("registrar", "N/A"),
                "creation_date": datetime.fromtimestamp(
                    attrs.get("creation_date", 0)
                ).strftime("%Y-%m-%d") if attrs.get("creation_date") else "N/A",
                "last_analysis_date": datetime.fromtimestamp(
                    attrs.get("last_analysis_date", 0)
                ).strftime("%Y-%m-%d") if attrs.get("last_analysis_date") else "N/A",
                "reputation": attrs.get("reputation", 0),
                "status": "OK"
            }
        elif response.status_code == 404:
            return {"domain": domain, "status": "NOT_FOUND_IN_VT"}
        elif response.status_code == 429:
            return {"domain": domain, "status": "RATE_LIMITED"}
        else:
            return {"domain": domain, "status": f"ERROR_{response.status_code}"}
    except Exception as e:
        return {"domain": domain, "status": f"EXCEPTION: {str(e)}"}


# ============================================================
# BULK PROCESSING
# ============================================================

def process_bulk(items, check_function, item_type="item"):
    """Process a list of IOCs with rate limiting"""
    results = []
    total = len(items)
    
    print(f"\n[*] Starting {item_type} lookups: {total} items")
    print(f"[*] Estimated time: ~{(total * DELAY_SECONDS) // 60} minutes")
    print(f"[*] Rate limit: 4 requests/min (free tier)\n")
    
    for i, item in enumerate(items, 1):
        print(f"[{i}/{total}] Checking {item_type}: {item}...", end=" ", flush=True)
        
        result = check_function(item)
        results.append(result)
        
        if result["status"] == "OK":
            mal = result.get("malicious", 0)
            sus = result.get("suspicious", 0)
            if mal > 0 or sus > 0:
                print(f"⚠️  {mal} malicious, {sus} suspicious")
            else:
                print("✅ Clean")
        else:
            print(f"❌ {result['status']}")
        
        # Rate limiting (skip on last item)
        if i < total:
            time.sleep(DELAY_SECONDS)
    
    return results


# ============================================================
# MAIN
# ============================================================

def main():
    if API_KEY == "YOUR_VT_API_KEY_HERE":
        print("❌ ERROR: Please set your VirusTotal API key in the script first!")
        print("   Get it from: https://www.virustotal.com/gui/my-apikey")
        return
    
    # ====== Process IPs ======
    if Path(IPS_INPUT_FILE).exists():
        print(f"\n{'='*60}")
        print(f"PROCESSING IPs from {IPS_INPUT_FILE}")
        print('='*60)
        
        df_ips = pd.read_csv(IPS_INPUT_FILE)
        ips = df_ips['ip'].dropna().unique().tolist()
        
        ip_results = process_bulk(ips, check_ip, "IP")
        
        # Save results
        pd.DataFrame(ip_results).to_csv(IPS_OUTPUT_FILE, index=False)
        print(f"\n✅ Saved {len(ip_results)} IP results to {IPS_OUTPUT_FILE}")
        
        # Summary
        malicious_ips = [r for r in ip_results if r.get("malicious", 0) > 0]
        print(f"\n📊 IP SUMMARY:")
        print(f"   Total checked: {len(ip_results)}")
        print(f"   With detections: {len(malicious_ips)}")
        print(f"   Clean: {len(ip_results) - len(malicious_ips)}")
    else:
        print(f"⚠️  {IPS_INPUT_FILE} not found, skipping IPs")
    
    # ====== Process Domains ======
    if Path(DOMAINS_INPUT_FILE).exists():
        print(f"\n{'='*60}")
        print(f"PROCESSING DOMAINS from {DOMAINS_INPUT_FILE}")
        print('='*60)
        
        df_domains = pd.read_csv(DOMAINS_INPUT_FILE)
        domains = df_domains['domain'].dropna().unique().tolist()
        
        domain_results = process_bulk(domains, check_domain, "domain")
        
        # Save results
        pd.DataFrame(domain_results).to_csv(DOMAINS_OUTPUT_FILE, index=False)
        print(f"\n Saved {len(domain_results)} domain results to {DOMAINS_OUTPUT_FILE}")
        
        # Summary
        malicious_domains = [r for r in domain_results if r.get("malicious", 0) > 0]
        print(f"\n📊 DOMAIN SUMMARY:")
        print(f"   Total checked: {len(domain_results)}")
        print(f"   With detections: {len(malicious_domains)}")
        print(f"   Clean: {len(domain_results) - len(malicious_domains)}")
    else:
        print(f"  {DOMAINS_INPUT_FILE} not found, skipping domains")
    
    print(f"\n{'='*60}")
    print("DONE!")
    print('='*60)
    print(f"\nNext steps:")
    print(f"  1. Open {IPS_OUTPUT_FILE} and {DOMAINS_OUTPUT_FILE} in Excel")
    print(f"  2. Sort by 'malicious' column (highest first)")
    print(f"  3. Copy the top findings into your analysis.md")
    print(f"  4. Update your IOCs sheet 'VT findings' column")


if __name__ == "__main__":
    main()
